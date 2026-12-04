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
- Six least-privilege roles, created by `deploy/postgres/roles.sql` (never run the
  Center as a superuser or as the schema owner):

  | Role | Purpose |
  | --- | --- |
  | `umc_migrator` | owns the schema; runs migrations **only** |
  | `umc_runtime` | the serving account: ordinary data DML, no DDL |
  | `umc_security` | the authorization-chain writes the serving role must not be able to forge |
  | `umc_backup` | `pg_dump` / base backup only |
  | `umc_restore` | restore target only |
  | `umc_readonly_ops` | operator read-only diagnostics |

  **Do not grant blanket DML yourself.** Table privileges are declared once, per
  table and per operation, in `internal/store/pg_grants.go`, and applied by
  migration 5 — which re-runs after every later migration, so a newly added table
  starts with **no** privilege for any role until it is classified. A hand-written
  `GRANT ... ON ALL TABLES` both defeats that and hands `umc_runtime` the ability
  to forge a purge confirmation (E6.1). The deployment order is:

  1. `psql -f deploy/postgres/roles.sql` as superuser — roles and `USAGE` only;
  2. start the Center once with the **migrator** DSN — creates the schema and
     applies the grant matrix;
  3. start it as `umc_runtime`, with `UM_CENTER_PG_SECURITY_DSN` pointing at
     `umc_security`.

  Step 2 is not optional: until it runs, the serving roles hold no table
  privileges and the Center fails closed.

The DSNs live only in `/etc/um-center/center.env` (mode 0600, `UM_CENTER_DB` and
`UM_CENTER_PG_SECURITY_DSN_FILE`), so they never appear in `argv`, `ps`, journald
or a unit dump. The security DSN must **not** be readable by whoever can read the
serving DSN, or the split is decorative.

The Center verifies the split on the live connections at startup and refuses to
serve when it is not real:

- a security credential file that is **configured but unreadable or empty** is a
  startup error, not a fallback to the serving role. "Neither variable set" is the
  single-role developer/test case; "`_FILE` points at something that is not there"
  is a mis-mounted credential, and the Center names the file instead of starting;
- a serving pool that authenticates as `umc_runtime` with **no** security pool is
  refused: the matrix removed that role's write access to the authorisation chain,
  so it would start and then fail every login with `SQLSTATE 42501`;
- a security pool that authenticates as the **same** role as the serving pool is
  refused: that is the self-authorising configuration the split exists to remove.

There is no override flag. The only single-role deployment that starts is one
whose connecting role is not `umc_runtime` — the migrator step above, and tests.

### Disk pressure (mandatory measurement)

`UM_CENTER_DISK_PATHS` names every path whose **volume** the 70/80/90/95 ladder
protects: the PostgreSQL data directory, the WAL directory, the security ledger,
the backup target and the maintenance workspace. Paths on the same volume are
de-duplicated, and the fullest volume decides the rung. The Center **refuses to
serve** when the variable is unset, because a Center that cannot measure its disk
would report `healthy` while having no idea. `UM_CENTER_ALLOW_UNPROTECTED_DISK=1`
is the explicit, loudly logged opt-out, and the status then reads `unknown`, never
`ok`. See `docs/um/um-127/17-e2-disk-pressure-amendment.md`.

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
