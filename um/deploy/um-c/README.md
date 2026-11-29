# UM-C isolated deployment examples (Draft, PRODUCTION HOLD)

These examples are placeholders for an isolated lab. They use `.invalid`
hostnames and no real credentials. No real Cloudflare/Tunnel/DNS/Access/IdP/
certificate or production resource may be created under this milestone.

## Files

- `cloudflared.example.yml` — Tunnel ingress that publishes **only** the loopback
  Web listener; never the local admin listener.
- `um-center.service.example` — systemd unit template with flags and no secrets
  in the environment.

## Host layout

```text
/etc/um-center/master.key            # protected master key, outside the DB/backups
/etc/um-center/admin-auth.json       # optional B4 local bearer auth (separate plane)
/etc/um-center/center.env            # 0600: UM_CENTER_DB=postgres://... (never argv)
/var/lib/um-center/security-ledger.jsonl     # independent append-only ledger
/var/lib/um-center/security-ledger.checkpoint.json  # signed head (Ed25519)
/opt/um-center/web/dist              # built Vue assets (npm run build)
/etc/cloudflared/um-c-tunnel.json    # Owner-managed tunnel credential (never commit)
```

The Center database is **PostgreSQL**. The SQLite path below is retained only for
the offline migration tool; a production Center started on a file path is refused
unless `UM_CENTER_ALLOW_SQLITE_RUNTIME=1` is set for local recovery work.

### PostgreSQL requirements

- PostgreSQL 17 (or newer supported major), local instance, **not** published to
  the internet; listen on loopback or a private interface only.
- Durability MUST stay at the server defaults the Center verifies at startup:
  `fsync=on`, `synchronous_commit=on`, `full_page_writes=on`, `wal_level>=replica`.
  The Center **refuses to start** otherwise, because a non-durable cluster would
  break the "ACK only after a committed transaction" contract.
- Three least-privilege roles (never run the Center as a superuser):
  - `um_migrator` — owns the schema and runs migrations only;
  - `um_runtime` — the service account: `CONNECT` + table DML, no DDL;
  - `um_backup` — `pg_dump`/base-backup only.

```sql
CREATE ROLE um_migrator LOGIN PASSWORD '...';       -- rotate via protected file
CREATE ROLE um_runtime  LOGIN PASSWORD '...';
CREATE ROLE um_backup   LOGIN PASSWORD '...';
CREATE DATABASE um_center OWNER um_migrator;
REVOKE ALL ON DATABASE um_center FROM PUBLIC;
GRANT CONNECT ON DATABASE um_center TO um_runtime, um_backup;
-- after migration, as um_migrator:
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO um_runtime;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO um_runtime;
ALTER DEFAULT PRIVILEGES IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO um_runtime;
ALTER DEFAULT PRIVILEGES IN SCHEMA public
  GRANT USAGE, SELECT ON SEQUENCES TO um_runtime;
```

The DSN lives only in `/etc/um-center/center.env` (mode 0600, `UM_CENTER_DB`), so
it never appears in `argv`, `ps`, journald or a unit dump.

### Security ledger (independent, outside the database)

The Center verifies the entire ledger hash chain at startup and refuses to serve
if it is broken or missing. It is deliberately **outside** PostgreSQL so a
database restore/PITR cannot rewind a key/node revocation or an event purge.

- Append ordering is `ledger write + fsync` → database commit → response. A crash
  between those steps leaves a ledger record without the DB mutation; the retry
  is idempotent and the ledger remains the authority on the security fact.
- `security-ledger.checkpoint.json` is an Ed25519-signed head. Keep a copy off the
  Center host: a valid-but-**older** ledger must be treated as stale and the
  restored Center must stay quarantined until the newest ledger is reconciled.
- Never delete or rewrite ledger lines. Rotation/sealing is an operator procedure
  in the UM-E runbook, and the pre-seal chain must be archived with its checkpoint.

## First boot sequence (lab)

```bash
# 0. Create the dedicated private state directory as the service account. The
#    center refuses to rewrite an existing foreign/shared/symlinked directory.
install -d -m 0700 -o um-center -g um-center /var/lib/um-center
# Upgrades from a pre-v13 layout must fix the existing parent explicitly:
#   chown um-center:um-center /var/lib/um-center && chmod 0700 /var/lib/um-center

# 1. Protected master key (owner/service account only).
um-center auth init-key --path /etc/um-center/master.key

# 2. One-time local platform_admin bootstrap; password is typed, not passed in argv.
#    This initializes the DB master-key sentinel before creating the account. For
#    an upgraded database with existing accounts but no sentinel use:
#    um-center auth key-init --db ... --master-key ...
um-center auth bootstrap --db "$UM_CENTER_DB" \
  --master-key /etc/um-center/master.key --username <admin>

# 3. Start center with the Web listener behind the synthetic/local Access test edge.
#    For a real deployment this requires Owner approval (HOLD).
systemctl start um-center
```

## Required production HOLD checks

- Owner approves the Cloudflare account/tunnel/Access application/IdP policy.
- The Access issuer/audience/JWKS values are real and configured; the synthetic
  test flag is absent.
- Real TLS certificates and hostnames are provisioned through the Owner process;
  machine TLS hostname is independent from the Web Access hostname.
- Master key is backed up offline with the DB; restore drill is approved.
- No public admin listener, no browser access to `/api/v1/*` through a bypass,
  no machine traffic through Cloudflare Access/browser routes.
- Linux Reality/Hysteria2 real-traffic blocker on #127 remains open.

For the detailed operator flows see `um/docs/um-c-runbook.md`.
