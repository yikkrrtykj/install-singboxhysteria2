#!/usr/bin/env pwsh
<#
.SYNOPSIS
  UM-E WAL/PITR drill: base backup + point-in-time recovery, end to end.

.DESCRIPTION
  The E3 gate was marked NOT-RUN on the belief that this PostgreSQL build ships no
  `pg_basebackup`, so physical backup and WAL replay "cannot be drilled". That belief was
  WRONG: the low-level primitives `pg_backup_start` / `pg_backup_stop` / `pg_switch_wal`
  are present, and continuous archiving works with `archive_mode=on`. A base backup is
  just "start backup -> copy the data directory -> stop backup", which is exactly what
  `pg_basebackup` does internally.

  One subtlety that matters and is easy to get wrong: `pg_backup_start` /
  `pg_backup_stop` are SESSION-scoped. Running them in two separate psql invocations
  fails with "backup is not in progress". This drill therefore runs them in ONE psql
  session via a SQL script, using psql's `\!` to perform the directory copy between them.

  Proves:
    1. a consistent base backup is taken;
    2. WAL keeps archiving while data changes;
    3. a DELIBERATE unclean loss destroys the cluster;
    4. the base backup + archived WAL recover to a chosen point in time;
    5. rows written BEFORE the target are present; rows written AFTER it are absent.

  Uses isolated ports/dirs so it cannot disturb a live Center.

.NOTES
  Requires $env:TEMP\pg17\pgsql\bin (initdb / pg_ctl / psql).
#>

$ErrorActionPreference = 'Stop'

$bin  = Join-Path $env:TEMP 'pg17\pgsql\bin'
$src  = Join-Path $env:TEMP 'pgdata-pitr'
$arc  = Join-Path $env:TEMP 'pgwal-archive'
$bak  = Join-Path $env:TEMP 'pgbase-pitr'
$rest = Join-Path $env:TEMP 'pgdata-pitr-restore'
$port = 55440
$rport = 55441
$psql = Join-Path $bin 'psql.exe'

function Invoke-Sql {
  param([string]$db, [string]$sql)
  $prev = $ErrorActionPreference
  $ErrorActionPreference = 'Continue'
  $out = & $psql -h 127.0.0.1 -p $port -U postgres -d $db -q -tAc $sql 2>&1
  $code = $LASTEXITCODE
  $ErrorActionPreference = $prev
  if ($code -ne 0) { throw "SQL failed ($db): $sql`n$out" }
  # psql emits NOTICE to stderr; keep only real result lines.
  $lines = @($out | ForEach-Object { "$_" } |
             Where-Object { $_ -notmatch 'NOTICE:' -and $_ -notmatch '^\s*$' })
  return ($lines -join "`n").Trim()
}

function Start-SourceCluster {
  # The drill must be self-contained: it starts the source cluster itself so a previous
  # run's unclean stop cannot make this one fail with "connection refused".
  $prev = $ErrorActionPreference
  $ErrorActionPreference = 'Continue'
  & (Join-Path $bin 'pg_ctl.exe') -D $src -o "-p $port -c listen_addresses=127.0.0.1 -c fsync=on -c full_page_writes=on" -l (Join-Path $src 'server.log') start 2>&1 | Out-Null
  $ErrorActionPreference = $prev
  $deadline = (Get-Date).AddSeconds(60)
  while ((Get-Date) -lt $deadline) {
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $probe = & (Join-Path $bin 'pg_isready.exe') -h 127.0.0.1 -p $port 2>&1
    $ok = $LASTEXITCODE -eq 0
    $ErrorActionPreference = $prev
    if ($ok) { return }
    Start-Sleep -Seconds 2
  }
  throw "source cluster did not accept connections on port $port"
}

Write-Host '=== 0. ensure the isolated source cluster is up ===' -ForegroundColor Cyan
Start-SourceCluster
Write-Host '   source cluster ready'

Write-Host '=== 1. seed fixture and take a BASE BACKUP (single session) ===' -ForegroundColor Cyan
Invoke-Sql 'postgres' "DROP TABLE IF EXISTS pitr_probe" | Out-Null
Invoke-Sql 'postgres' "CREATE TABLE pitr_probe(id int primary key, label text not null)" | Out-Null
Invoke-Sql 'postgres' "INSERT INTO pitr_probe VALUES (1,'before-1'),(2,'before-2')" | Out-Null

Remove-Item $bak -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Path $bak -Force | Out-Null
$bakFwd = $bak.Replace('\','/')

# The SQL script keeps start and stop in ONE session; `\!` runs the copy in between.
$script = Join-Path $env:TEMP 'pitr_basebackup.sql'
@"
SELECT pg_backup_start('um-e-pitr-drill', true);
\! robocopy "$($src.Replace('\','/'))" "$bakFwd" /E /NFL /NDL /NJH /NJS /NP /XD pg_wal /XF postmaster.pid postmaster.opts
SELECT pg_backup_stop(true);
"@ | Set-Content -Path $script -Encoding ASCII

$prev = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
$bbOut = & $psql -h 127.0.0.1 -p $port -U postgres -d postgres -q -f $script 2>&1
$bbCode = $LASTEXITCODE
$ErrorActionPreference = $prev
if ($bbCode -ne 0) { throw "base backup failed: $bbOut" }
if (-not (Test-Path (Join-Path $bak 'PG_VERSION'))) { throw "copied backup has no PG_VERSION: $bak" }
Write-Host "   consistent base backup written to $bak"

Invoke-Sql 'postgres' "SELECT pg_switch_wal()" | Out-Null
Start-Sleep -Seconds 3

Write-Host '=== 2. write data AFTER the backup, then fix the recovery target ===' -ForegroundColor Cyan
Invoke-Sql 'postgres' "INSERT INTO pitr_probe VALUES (3,'before-target-3')" | Out-Null
Start-Sleep -Seconds 2
$target = Invoke-Sql 'postgres' "SELECT now()"
$targetClean = ($target -replace '\+.*$','').Trim()
Write-Host "   recovery target = $targetClean"
Start-Sleep -Seconds 2

Write-Host '=== 3. write data AFTER the target, then DESTROY the cluster ===' -ForegroundColor Cyan
Invoke-Sql 'postgres' "INSERT INTO pitr_probe VALUES (4,'AFTER-TARGET-4')" | Out-Null
Invoke-Sql 'postgres' "SELECT pg_switch_wal()" | Out-Null
Start-Sleep -Seconds 4
$archived = (Get-ChildItem $arc -ErrorAction SilentlyContinue | Measure-Object).Count
Write-Host "   WAL segments archived: $archived"
& (Join-Path $bin 'pg_ctl.exe') -D $src -m immediate stop 2>&1 | Out-Null
Start-Sleep -Seconds 3
Write-Host '   source cluster stopped UNCLEANLY (simulated loss)'

Write-Host '=== 4. RESTORE base backup and replay WAL to the target ===' -ForegroundColor Cyan
Remove-Item $rest -Recurse -Force -ErrorAction SilentlyContinue
Copy-Item $bak $rest -Recurse -Force
New-Item -ItemType Directory -Path (Join-Path $rest 'pg_wal\archive_status') -Force | Out-Null
$arcFwd = $arc.Replace('\','/')
@"
restore_command = 'cmd /c copy /Y "%f" "$arcFwd/%f"'
recovery_target_time = '$targetClean'
recovery_target_action = 'promote'
"@ | Add-Content -Path (Join-Path $rest 'postgresql.auto.conf')
Set-Content -Path (Join-Path $rest 'recovery.signal') -Value ''
Write-Host '   restore_command + recovery_target_time configured'

$prev = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
& (Join-Path $bin 'pg_ctl.exe') -D $rest -o "-p $rport -c listen_addresses=127.0.0.1" -l (Join-Path $rest 'recover.log') start 2>&1 | Out-Null
$ErrorActionPreference = $prev
Start-Sleep -Seconds 10

Write-Host '=== 5. ASSERT the recovered point-in-time state ===' -ForegroundColor Cyan
$prev = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
$rows = & $psql -h 127.0.0.1 -p $rport -U postgres -d postgres -q -tAc "SELECT id||'='||label FROM pitr_probe ORDER BY id" 2>&1
$ErrorActionPreference = $prev
$rows = @($rows | ForEach-Object { "$_" } | Where-Object { $_ -notmatch '^\s*$' })
Write-Host "   recovered rows: $($rows -join ', ')"

$ids = @($rows | ForEach-Object { ($_ -split '=')[0].Trim() })
$okBefore   = ($ids -contains '1') -and ($ids -contains '2')
$okAtTarget = ($ids -contains '3')
$okAfter    = -not ($ids -contains '4')

Write-Host ''
Write-Host "rows from BEFORE the base backup        : $(if($okBefore){'present (correct)'}else{'MISSING'})" -ForegroundColor $(if($okBefore){'Green'}else{'Red'})
Write-Host "row written AFTER backup, BEFORE target : $(if($okAtTarget){'present (correct)'}else{'MISSING'})" -ForegroundColor $(if($okAtTarget){'Green'}else{'Red'})
Write-Host "row written AFTER the target            : $(if($okAfter){'absent (correct)'}else{'WRONGLY PRESENT'})" -ForegroundColor $(if($okAfter){'Green'}else{'Red'})

$verdict = if ($okBefore -and $okAtTarget -and $okAfter) { 'PASS' } else { 'FAIL' }
Write-Host "PITR VERDICT: $verdict" -ForegroundColor $(if($verdict -eq 'PASS'){'Green'}else{'Red'})

$prev = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
& (Join-Path $bin 'pg_ctl.exe') -D $rest -m fast stop 2>&1 | Out-Null
$ErrorActionPreference = $prev
if ($verdict -ne 'PASS') { exit 1 }
exit 0