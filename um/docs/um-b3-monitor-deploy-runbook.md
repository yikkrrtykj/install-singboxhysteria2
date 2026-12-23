# UM-G2-B B3 — Go Monitor service deployment, upgrade, rollback and default switch

- Status: **B3 IN PROGRESS** (runbook + code; never executed on a real host; no release
  candidate has been cut). The product remains on `PRODUCTION HOLD` / `R1 HOLD` /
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
  - `lib/um-monitor-service-pin.sh` — trusted digests (currently **UNPUBLISHED**).
  - `lib/um-monitor-service-static.sha256` — the reviewed 4-file static shell manifest.
- Evidence: `docs/um/um-127/25-um-g2b-b2-checkpoint.md` §27–§29.

## 1. What a DARK deployment is (the default)

The unit's `ExecStart` is the launcher, which passes fixed flags:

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
  enters the environment or argv. Without it the collector has no token and reports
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

## 2. Publication states and trust (why install refuses today)

`lib/um-monitor-service-pin.sh` declares `PIN_STATE="unpublished"`. The installer
reads it with `sed` (the pin is data, never sourced) and **refuses** an install until
the pin says `published` with real digests. A publish sequence is:

1. All B3 release gates pass (exact-HEAD CI green, independent review, owner
   approval).
2. Push tag `um-monitor-service-v<version>` at exactly the accepted code commit.
   `.github/workflows/um-monitor-service-release.yml` runs preflight (tag→commit,
   immutability), builds amd64 + arm64 on pinned ubuntu-24.04, executes both
   identities (qemu for arm64), re-proves identity from outside the build, verifies
   `SHA256SUMS`, and publishes a **pre-release** (never Latest). It does not edit the
   pin.
3. The workflow's Step Summary prints the real digests. Paste them into
   `lib/um-monitor-service-pin.sh` in the follow-up Integration Commit, set
   `PIN_STATE="published"`, `PIN_VERSION`, `PIN_BASE_URL`, `PIN_SHA256_AMD64`,
   `PIN_SHA256_ARM64`. That edit is reviewed source.

At install/upgrade time the order is: pin shape/state → download (or `--release-dir`)
→ SHA-256 vs pin → `artifact.json` schema/component/class/version/digest (when
present) → ONLY THEN execute `--version` and compare component, version, goos/arch,
build_class, source commit, source tree, toolchain → static shell vs
`lib/um-monitor-service-static.sha256` → mutate files. An unpublished pin, wrong
digest, dev-class manifest or tampered static file is refused **before any file is
installed** and before any candidate byte is executed.

## 3. Install (fresh host or Python → Go cutover)

Prerequisites: Ubuntu 24.04, root, systemd. Back up `/var/lib/singbox-monitor` (it
holds the Python history) and `/etc/singbox-monitor` if present; keep `sing-box`
untouched; `singbox_api DISABLED`.

```bash
# 1. verify the reviewed source and pin state
sudo lib/um-monitor-service-pin.sh 2>/dev/null || true   # data only; read the file
grep -E '^SBXCM_UM_MONITOR_SERVICE_PIN_(STATE|VERSION|BASE_URL|SHA256)' lib/um-monitor-service-pin.sh

# 2. (fresh host only) write credentials with the Python oracle — installer never does
#    e.g. sudo python3 monitor-v2/webapp.py setup --data-dir /var/lib/singbox-monitor
#    or: AuthStore(data_dir).set_password(...) + AccessPolicy(data_dir).add('127.0.0.1')
#    On a Python cutover host the files already exist; do not rewrite them.

# 3. install (DARK; starts the unit)
sudo bash um/deploy/linux/install-monitor-service.sh install

# 4. inspect
sudo systemctl status singbox-monitor.service --no-pager
sudo bash um/deploy/linux/install-monitor-service.sh status
curl -fsS http://127.0.0.1:9191/api/v1/session | jq .
```

Acceptance after install (the CI lab asserts these; see §6):
`/api/v1/session` 200 `authenticated:false`, `monitor_running:true`,
`password_configured:true`, `history_enabled:true`; login with the Python-oracle
password 200 + `monitor_session`; authenticated `GET /api/v1/snapshot` is a 200
tracker document (`snapshot_version`, `web_status`, `batch_count`, ...) and not a
pyval dump; `/api/v1/stream` gives `retry:` + `event: snapshot`; timeline reports
`history.enabled:true` and probes DARK; `POST /api/v1/remote-probes/ingest` is 404;
P6 routes are closed refusals; static shell bytes equal the reviewed manifest;
history DB at `/var/lib/singbox-monitor/diagnostics/history.sqlite3` with
`PRAGMA integrity_check=ok` and `schema_version=5`, no second DB at the data-root;
data root is `sboxweb:sboxweb 0700`; `systemctl stop` exits 0 (`ExecMainStatus=0`)
with no surviving process; restart comes back healthy.

If any step fails: `sudo bash um/deploy/linux/install-monitor-service.sh uninstall`
(keeps data) and investigate; do not "observe a sick host".

## 4. Upgrade and rollback

```bash
sudo bash um/deploy/linux/install-monitor-service.sh upgrade
```

- Refuses when not installed, refuses an older version (use rollback), refuses the
  same version, refuses an unpublished pin or any digest/identity/static mismatch
  before touching the host.
- Stops only `singbox-monitor.service`; stages the current binary/static/unit in the
  pending slot; installs launcher/static/binary/unit in that order; starts the unit
  and requires `/api/v1/session` healthy.
- **Any failure after staging** (a file step, the start, the health probe) restores the
  staged previous release, restarts it, and exits non-zero. The rollback slot is not
  consumed by a failed upgrade.
- On success the staged copy becomes the rollback slot (`.prev` files); the data root,
  credentials and history DB are not touched; state file records `installed` and
  `previous`.

```bash
sudo bash um/deploy/linux/install-monitor-service.sh rollback
```

Restores the previous slot (binary + static tree + unit), restarts, requires health,
clears the previous slot. Data root and schema untouched. If there is no previous slot
it refuses. A rollback to a release that cannot read the current schema cannot be
performed by this installer (schema is never downgraded); restore the whole data root
from the pre-upgrade backup instead (see §5).

`uninstall` removes unit/binary/launcher/static/state and **keeps** the data root and
config. `uninstall --purge-state` removes `/var/lib/singbox-monitor` and
`/etc/singbox-monitor` too.

## 5. Database rollback rule (unchanged from the B3 checklist)

- History is never downgraded in place. The install/upgrade/rollback commands never
  edit or delete the database. Rolling back to a release that understands schema 5 is
  safe (the CI drill asserts the same inode/integrity/schema across upgrade,
  failed-upgrade restore and rollback).
- If an operator must restore an older history file, stop the unit, restore the whole
  `/var/lib/singbox-monitor` from the root-only pre-upgrade backup, verify with the
  Python oracle (`inspect`: v5, `PRAGMA integrity_check=ok`, no `-journal`/`-wal`
  residue), then start.
- Credentials: the installer never rewrites `auth.json`/`access.json`; the CI drill
  asserts their SHA-256 is unchanged across install, upgrade and rollback.

## 6. Explicit opt-in default switch (DARK → active monitoring)

The installed default is **DARK**. Switching to real monitoring is a separate,
explicit, owner-approved operation; nothing in the installer or the unit turns it on.
The default switch is **NOT RUN** and this section is the checklist for it.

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
   not reconfigured and `singbox_api DISABLED` stays).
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
- real systemd unit start/stop/restart as sboxweb with the DARK HTTP/disk suite;
- real installer refusals (non-root, unpublished, bad digest not executed, dev
  manifest, tampered static, absent upgrade, downgrade), install, upgrade, automatic
  restore after a failed file-install phase, manual rollback, uninstall/purge — with
  release-class artifacts built from the checkout and real Python-oracle credentials;
- real release workflow code paths: build-identity tests in Go; **the tag-triggered
  release workflow has not run** (no tag, no release, no artifact; pin stays
  unpublished);
- not run: a real production/staging host install, real `systemd` on a non-disposable
  host, actual P6/quality publication through the unit, traffic-export/journal
  opt-in, the default switch itself, and the symlink/tamper cases a compromised root
  could create on the host (out of the installer's threat model: it runs as root).