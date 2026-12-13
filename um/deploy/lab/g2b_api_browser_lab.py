#!/usr/bin/env python3
"""UM-G2-B: formal-service API parity, persistence takeover and browser lane.

This is the driver for `.github/workflows/um-g2b-api-browser.yml`. It runs on a
Linux CI host, outside the container-free dev host, and it deliberately does NOT
duplicate the pure unit-test suites that already live in `um/`; it drives the
FORMAL service (`um-monitor-service`) over a real TCP socket, with the real
Python oracle modules for state material, and records machine-readable evidence.

Three modes, one workflow job each:

``api-parity``
    Start the formal service as a non-root user with the REAL `sbox-cm` daemon
    (installed at the product's fixed paths, the same way the Checkpoint-A
    business lane does it). Execute REAL successful operations for every mounted
    read/write route family, then compare the Go method surface with the Python
    oracle dispatch extracted MECHANICALLY from ``monitor-v2/web/server.py``
    (ast for the module constants and the ``_route_get`` / ``_route_post`` /
    ``_recovery_route`` if-chains). Any route/method/gate divergence is a FAIL
    unless it is listed in ``REGISTERED_DEVIATIONS`` with a docs reference.

``persistence``
    History schema-migration ladder (CPython-built v1..v5 databases opened by the
    REAL service and re-opened by CPython), plus a Python->Go->Python round trip
    for `auth.json` / `access.json`. The remote-probe store+registry and the host
    evidence plane are covered by the repository's own interop tests, which the
    workflow runs separately and checks for SKIP.

``browser``
    Start the same lab and run the Playwright Chromium check in
    ``g2b_browser_lab/browser_check.cjs``: load the existing static shell, log in
    through the UI, assert rendered dashboard content and zero console errors,
    perform a real client-export download through the UI, and record every
    request URL.

Exit status is 0 only when every check in the mode passed. A SKIP is a FAIL in
this driver by construction: there is no skip machinery, only checks.

Usage (Linux)::

    sudo python3 um/deploy/lab/g2b_api_browser_lab.py api-parity \\
        --monitor-bin "$RUNNER_TEMP/g2b-bin/um-monitor-service" \\
        --engine-bin  "$RUNNER_TEMP/g2b-bin/um-config-txn" \\
        --artifacts   "$RUNNER_TEMP/g2b-api-parity"

    sudo python3 um/deploy/lab/g2b_api_browser_lab.py persistence \\
        --monitor-bin "$RUNNER_TEMP/g2b-bin/um-monitor-service" \\
        --artifacts   "$RUNNER_TEMP/g2b-persistence"

    sudo python3 um/deploy/lab/g2b_api_browser_lab.py browser \\
        --monitor-bin "$RUNNER_TEMP/g2b-bin/um-monitor-service" \\
        --engine-bin  "$RUNNER_TEMP/g2b-bin/um-config-txn" \\
        --browser-script um/deploy/lab/g2b_browser_lab/browser_check.cjs \\
        --node-modules "$RUNNER_TEMP/pw/node_modules" \\
        --artifacts   "$RUNNER_TEMP/g2b-browser"

The driver is written to Python 3.10 (the floor used by the runner's `python3`
on some qualification hosts): no 3.11+ syntax, no `tomllib`, no `match`.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import http.client
import json
import os
import re
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
import traceback
from contextlib import contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path[:0] = [
    str(ROOT / 'monitor-v2'),
    str(ROOT / 'tests/remote-production'),
    str(ROOT / 'tools'),
]


def git_head() -> str:
    """The commit actually checked out, so the evidence names the tested tree."""
    try:
        return subprocess.check_output(
            ['git', '-C', str(ROOT), 'rev-parse', 'HEAD'],
            text=True, stderr=subprocess.DEVNULL).strip()
    except Exception:  # noqa: BLE001 - evidence field, never a stage result
        return ''


def evidence_head() -> str:
    """The head the evidence claims: the checked-out commit, env as fallback."""
    return git_head() or os.environ.get('G2B_HEAD', '').strip()


# ---------------------------------------------------------------- fixed facts --

SERVICE_USER = 'sboxweb'
SERVICE_GROUP = 'sboxweb'
MONITOR_DATA = Path('/var/lib/singbox-monitor')
MONITOR_CONFIG = Path('/etc/singbox-monitor')
HELPER_DIR = Path('/usr/local/lib/sbox-cm')
STATE_DIR = Path('/var/lib/sbox-cm')
PROXY_ROOT = Path('/root/sbox')
SOCKET_PATH = Path('/run/sbox-cm/sbox-cm.sock')

DEFAULT_PORT = 19191
PASSWORD = 'g2b-api-browser-2026'
NEW_PASSWORD = 'g2b-api-browser-2026-rotated'
CLIENT_NAME = 'event-pc'
RESERVED_NAME = 'legacy'
MONITOR_VERSION = 'g2b-api-browser'

SERVER_PY = ROOT / 'monitor-v2/web/server.py'
DISPATCH_GO = ROOT / 'um/internal/monitorcore/monitorweb/dispatch.go'
ROUTES_GO = ROOT / 'um/internal/monitorcore/monitorweb/routes.go'
REMOTE_PROBE_INIT = ROOT / 'monitor-v2/remote_probe/__init__.py'
HISTORY_MAKE_DB = ROOT / 'um/internal/monitorcore/history/testdata/make_db.py'

# The oracle's dispatch entry points, in one place. The extractor refuses to run
# if any of these names disappears: a refactor that renames them must update the
# extraction, not silently degrade the parity matrix to an empty comparison.
ORACLE_HANDLER_CLASS = 'MonitorRequestHandler'

# Registered response differences from docs/um/um-127/25-um-g2b-b2-checkpoint.md
# §2.1: incident/evidence/marker read-family error TEXT that the Go port has not
# yet aligned. They are registered, not ignored: every entry here must be
# OBSERVED at run time; an unobserved entry is reported, and any other
# divergence is a FAIL.
CHECKPOINT_REF = 'docs/um/um-127/25-um-g2b-b2-checkpoint.md §2.1'
REGISTERED_DEVIATIONS = {
    ('GET', '/api/v1/incidents/xyz'):
        'invalid non-canonical incident id: oracle answers 404 incident_not_found; '
        'Go dispatch resolves it to the closed FamilyNotFound 404. Status identical; '
        'token difference is the registered incident read-family error-text gap.',
}
# Tokens the checkpoint records as still Go-invented in the incident read family.
REGISTERED_GO_INVENTED_TOKENS = {'invalid request', 'not available', 'not found'}

METHOD_CLOSURE_VERBS = ('PUT', 'DELETE', 'PATCH', 'OPTIONS', 'TRACE', 'CONNECT')
ALLOW_ALL = 'GET, POST'


# ---------------------------------------------------------------------- report --

class LaneError(Exception):
    pass


class Lane:
    """The report: every check is recorded; a SKIP does not exist here."""

    def __init__(self, mode, artifacts):
        self.mode = mode
        self.artifacts = Path(artifacts)
        self.artifacts.mkdir(parents=True, exist_ok=True)
        self.started = time.time()
        self.rows = []
        self.current_stage = None

    @contextmanager
    def stage(self, name):
        previous = self.current_stage
        self.current_stage = name
        try:
            yield self
        finally:
            self.current_stage = previous

    def add(self, name, ok, detail=''):
        row = {
            'stage': self.current_stage or '',
            'check': name,
            'status': 'PASS' if ok else 'FAIL',
            'detail': '' if ok else str(detail)[:4000],
        }
        self.rows.append(row)
        mark = 'PASS' if ok else 'FAIL'
        print('[%s] %-58s %s' % (mark, name, '' if ok else str(detail)[:600]))
        return ok

    def check(self, name, condition, detail=''):
        return self.add(name, bool(condition), detail)

    def check_equal(self, name, got, want):
        return self.add(name, got == want, 'got %r, want %r' % (got, want))

    def check_in(self, name, got, allowed):
        return self.add(name, got in allowed,
                        'got %r, want one of %r' % (got, allowed))

    def fail(self, name, detail):
        return self.add(name, False, detail)

    def ok(self):
        return all(row['status'] == 'PASS' for row in self.rows)

    def save(self, name='report.json'):
        payload = {
            'mode': self.mode,
            'head': evidence_head(),
            'head_env': os.environ.get('G2B_HEAD', '').strip(),
            'started_at': self.started,
            'seconds': round(time.time() - self.started, 3),
            'ok': self.ok(),
            'checks': self.rows,
        }
        path = self.artifacts / name
        path.write_text(json.dumps(payload, indent=2, sort_keys=True) + '\n',
                        encoding='utf-8')
        return path


# ----------------------------------------------------------------------- utils --

def sha256_bytes(raw):
    return hashlib.sha256(raw).hexdigest()


def sha256_file(path):
    handle = hashlib.sha256()
    with open(path, 'rb') as source:
        for chunk in iter(lambda: source.read(1 << 20), b''):
            handle.update(chunk)
    return handle.hexdigest()


def run(cmd, *, user=None, env=None, cwd=None, timeout=120, check=False):
    result = subprocess.run(
        [str(part) for part in cmd], user=user, env=env, cwd=cwd,
        timeout=timeout, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if check and result.returncode != 0:
        raise LaneError('command failed (%d): %s\n%s' % (
            result.returncode, ' '.join(str(part) for part in cmd),
            result.stderr.decode('utf-8', 'replace')[-4000:]))
    return result


def write_owned(path, raw, mode=0o600, uid=0, gid=0):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW,
                 mode)
    try:
        os.fchown(fd, uid, gid)
        os.fchmod(fd, mode)
        os.write(fd, raw)
        os.fsync(fd)
    finally:
        os.close(fd)


def service_ids():
    import grp
    import pwd
    try:
        return pwd.getpwnam(SERVICE_USER), grp.getgrnam(SERVICE_GROUP)
    except KeyError as exc:
        raise LaneError('user/group %s missing (the workflow creates them): %s'
                        % (SERVICE_USER, exc))


def require_linux_root():
    if sys.platform != 'linux':
        raise LaneError('this lane runs on Linux only (got %s)' % sys.platform)
    if os.geteuid() != 0:
        raise LaneError('the lane prepares root-owned authority; run it as root')


def _system_tool(name):
    found = shutil.which(name)
    if found:
        return found
    for directory in ('/usr/sbin', '/sbin', '/usr/bin', '/bin'):
        candidate = os.path.join(directory, name)
        if os.path.isfile(candidate):
            return candidate
    raise LaneError('required system tool missing: %s' % name)


def ensure_service_user():
    if subprocess.run([_system_tool('getent'), 'group', SERVICE_GROUP],
                      stdout=subprocess.DEVNULL).returncode != 0:
        run([_system_tool('groupadd'), '--system', SERVICE_GROUP], check=True)
    if subprocess.run(['id', '-u', SERVICE_USER],
                      stdout=subprocess.DEVNULL).returncode != 0:
        run([_system_tool('useradd'), '--system', '--gid', SERVICE_GROUP,
             '--home-dir', '/nonexistent', '--shell', '/usr/sbin/nologin',
             SERVICE_USER], check=True)
    return service_ids()


def remove_tree_if_expected(path, allowed_roots):
    """Delete a lab directory, but only after proving the path is expected.

    The lane wipes fixed product paths it owns for a qualification run; a typo in
    a constant must never delete something else, so the resolved absolute path is
    checked against an explicit allow-list first.
    """
    path = Path(os.path.abspath(str(path)))
    if path not in [Path(os.path.abspath(str(root))) for root in allowed_roots]:
        raise LaneError('refusing to delete unexpected path %s' % path)
    if path.is_symlink():
        raise LaneError('refusing to delete symlink %s' % path)
    if path.exists():
        shutil.rmtree(path)
    path.mkdir(parents=True, mode=0o700)
    return path


def chown_tree(root, uid, gid):
    os.chown(root, uid, gid)
    for base, dirs, files in os.walk(root):
        for name in dirs:
            os.chown(os.path.join(base, name), uid, gid)
        for name in files:
            os.chown(os.path.join(base, name), uid, gid)


def wait_until(predicate, timeout, description):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            value = predicate()
            if value:
                return value
        except Exception as exc:  # noqa: BLE001 - a retried readiness probe
            last = exc
        time.sleep(0.1)
    raise LaneError('timed out waiting for %s%s' % (
        description, '' if last is None else ' (last error: %r)' % (last,)))


# ------------------------------------------------------------------ HTTP client --

class Client:
    """The browser spine over a real socket: cookie + CSRF, one connection each."""

    def __init__(self, port, *, cookie=None, csrf=None, log=None, scheme='http'):
        self.port = port
        self.scheme = scheme
        self.cookie = cookie
        self.csrf = csrf
        self.log = log if log is not None else []

    def request(self, method, path, body=None, *, headers=None, timeout=30,
                cookie=True, csrf=True):
        connection_cls = (http.client.HTTPSConnection if self.scheme == 'https'
                          else http.client.HTTPConnection)
        connection = connection_cls('127.0.0.1', self.port, timeout=timeout)
        sending = {}
        if headers:
            sending.update(headers)
        payload = None
        if body is not None:
            payload = body if isinstance(body, bytes) else json.dumps(body).encode()
            sending['Content-Type'] = 'application/json'
            sending['Content-Length'] = str(len(payload))
        if cookie and self.cookie:
            sending['Cookie'] = 'monitor_session=' + self.cookie
        if csrf and method == 'POST' and self.csrf:
            sending['X-CSRF-Token'] = self.csrf
        status, response_headers, raw = 0, {}, b''
        try:
            connection.request(method, path, payload, sending)
            response = connection.getresponse()
            status = response.status
            response_headers = {}
            for key, value in response.getheaders():
                response_headers.setdefault(key.lower(), value)
            raw = response.read()
        finally:
            connection.close()
        record = {'method': method, 'path': path, 'status': status,
                  'allow': response_headers.get('allow', ''),
                  'content_type': response_headers.get('content-type', ''),
                  'bytes': len(raw)}
        self.log.append(record)
        return status, response_headers, raw

    def json_request(self, method, path, body=None, **kwargs):
        status, headers, raw = self.request(method, path, body, **kwargs)
        payload = None
        try:
            payload = json.loads(raw) if raw else None
        except ValueError:
            payload = None
        return status, headers, payload, raw


def token_of(payload):
    if isinstance(payload, dict):
        error = payload.get('error')
        if isinstance(error, str):
            return error
    return ''


def login(client, password=PASSWORD):
    status, headers, payload, raw = client.json_request(
        'POST', '/api/v1/login', {'password': password}, cookie=False, csrf=False)
    if status != 200:
        raise LaneError('login answered %s: %r' % (status, raw[:400]))
    set_cookie = headers.get('set-cookie', '')
    for part in set_cookie.split(';'):
        part = part.strip()
        if part.startswith('monitor_session='):
            client.cookie = part.split('=', 1)[1]
    if not client.cookie:
        raise LaneError('login answered no monitor_session cookie')
    status, _headers, document, raw = client.json_request('GET', '/api/v1/session')
    if status != 200:
        raise LaneError('session probe after login = %s' % status)
    client.csrf = document.get('csrf_token')
    return document


def read_sse(port, cookie, timeout=20):
    """Read the SSE stream until the first snapshot frame or the deadline.

    The server's contract is the oracle's: `retry: 3000` immediately, then one
    `event: snapshot` frame per publication. Reading it over a raw socket keeps
    this independent of the request client's keep-alive assumptions.
    """
    deadline = time.monotonic() + timeout
    data = b''
    with socket.create_connection(('127.0.0.1', port), timeout=timeout) as sock:
        sock.sendall(
            ('GET /api/v1/stream HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n'
             'Cookie: monitor_session=%s\r\nAccept: text/event-stream\r\n'
             'Connection: close\r\n\r\n' % (port, cookie)).encode('ascii'))
        while time.monotonic() < deadline:
            sock.settimeout(max(0.2, deadline - time.monotonic()))
            try:
                chunk = sock.recv(65536)
            except socket.timeout:
                break
            if not chunk:
                break
            data += chunk
            if b'event: snapshot' in data:
                break
    return data.decode('utf-8', 'replace')


# ------------------------------------------------------------------ process kit --

class Process:
    def __init__(self, label, cmd, *, user=None, group=None, log_path=None,
                 env=None):
        self.label = label
        self.log_path = Path(log_path) if log_path else None
        if self.log_path:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._handle = open(self.log_path, 'wb') if self.log_path else None
        # The service must run with BOTH the unprivileged uid and gid of the
        # packaged unit, and with an empty supplementary-group set: passing only
        # `user=` would leave the child in root's group set, which is not the
        # production privilege boundary this lane claims to test.
        identity = {}
        if user is not None:
            identity['user'] = user
            identity['group'] = group or SERVICE_GROUP
            identity['extra_groups'] = []
        self.proc = subprocess.Popen(
            [str(part) for part in cmd], env=env,
            stdin=subprocess.DEVNULL,
            stdout=self._handle if self._handle else subprocess.DEVNULL,
            stderr=subprocess.STDOUT, start_new_session=True, **identity)

    def stop(self, timeout=25):
        if self.proc.poll() is not None:
            code = self.proc.returncode
        else:
            self.proc.send_signal(signal.SIGTERM)
            try:
                code = self.proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                code = self.proc.wait(timeout=10)
        if self._handle:
            self._handle.close()
            self._handle = None
        return code

    def kill(self):
        if self.proc.poll() is None:
            try:
                self.proc.kill()
            except OSError:
                pass
        if self._handle:
            self._handle.close()
            self._handle = None


class Service:
    def __init__(self, binary, data_dir, port, *, user=None, static_dir=None,
                 management_socket=None, artifacts=None, extra_args=()):
        self.binary = Path(binary)
        self.data_dir = Path(data_dir)
        self.port = port
        self.user = user
        self.static_dir = Path(static_dir) if static_dir else None
        self.management_socket = management_socket
        self.artifacts = Path(artifacts) if artifacts else None
        self.extra_args = list(extra_args)
        self.process = None

    def start(self):
        command = [str(self.binary), '--data-dir', str(self.data_dir),
                   '--listen', '127.0.0.1', '--port', str(self.port),
                   '--monitor-version', MONITOR_VERSION, '--verbose']
        if self.static_dir is not None:
            command += ['--static-dir', str(self.static_dir)]
        command += ['--management-socket',
                    '' if self.management_socket is None
                    else str(self.management_socket)]
        command += self.extra_args
        log_path = (self.artifacts / 'um-monitor-service.log'
                    if self.artifacts else None)
        self.process = Process('um-monitor-service', command, user=self.user,
                               log_path=log_path)
        return self

    def wait_session(self, timeout=40):
        client = Client(self.port)
        wait_until(lambda: client.request('GET', '/api/v1/session',
                                          cookie=False)[0] == 200,
                   timeout, 'formal service /api/v1/session')
        return client

    def stop(self, expect_zero=True):
        if self.process is None:
            return None
        code = self.process.stop()
        self.process = None
        return code

    def kill(self):
        if self.process is not None:
            self.process.kill()
            self.process = None


# ------------------------------------------------------------ lab authority ----

def install_helper(engine_bin):
    """Install the REAL sbox-cm daemon/worker at the product's fixed paths.

    This mirrors the Checkpoint-A business lane: the helper files are the
    repository's own, the paths are the production ones, and nothing about the
    management/P6 success paths is stubbed. The config-transaction engine is
    installed because the worker's default backend is the Go engine with no
    silent fallback to shell.
    """
    HELPER_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(HELPER_DIR, 0o755)
    os.chown(HELPER_DIR, 0, 0)
    for name, mode in (('sbox-cm', 0o755), ('sbox-cm-ops', 0o755),
                       ('p6_provision.py', 0o644)):
        source = ROOT / 'sbox-cm' / name
        if not source.is_file():
            raise LaneError('helper source missing: %s' % source)
        target = HELPER_DIR / name
        shutil.copyfile(source, target)
        os.chown(target, 0, 0)
        os.chmod(target, mode)
    lib_dir = HELPER_DIR / 'lib'
    lib_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(lib_dir, 0o755)
    for name in ('client-management.sh', 'sbox-cm-state.sh'):
        target = lib_dir / name
        shutil.copyfile(ROOT / 'lib' / name, target)
        os.chown(target, 0, 0)
        os.chmod(target, 0o644)
    target = HELPER_DIR / 'um-config-txn'
    shutil.copyfile(engine_bin, target)
    os.chown(target, 0, 0)
    os.chmod(target, 0o755)
    link = Path('/usr/local/bin/um-config-txn')
    if link.exists() or link.is_symlink():
        link.unlink()
    link.symlink_to(target)

    remove_tree_if_expected(STATE_DIR, [STATE_DIR, '/var/lib/sbox-cm'])
    os.chmod(STATE_DIR, 0o700)
    os.chown(STATE_DIR, 0, 0)
    remove_tree_if_expected(PROXY_ROOT, [PROXY_ROOT, '/root/sbox'])
    os.chmod(PROXY_ROOT, 0o700)
    os.chown(PROXY_ROOT, 0, 0)


def write_proxy_config():
    """The real server config + state file the helper renders and lists from."""
    config = {
        'inbounds': [
            {
                'type': 'vless', 'tag': 'vless-in', 'listen_port': 443,
                'users': [
                    {'name': RESERVED_NAME, 'uuid': 'legacy-uuid',
                     'flow': 'xtls-rprx-vision'},
                    {'name': CLIENT_NAME,
                     'uuid': '11111111-2222-3333-4444-555555555555',
                     'flow': 'xtls-rprx-vision'},
                ],
                'tls': {'server_name': 'www.example.com',
                        'reality': {'short_id': ['1234abcd']}},
            },
            {
                'type': 'hysteria2', 'tag': 'hy2-in', 'listen_port': 8443,
                'users': [
                    {'name': RESERVED_NAME, 'password': 'legacy-pass'},
                    {'name': CLIENT_NAME, 'password': 'g2b-hy2-lab-pass'},
                ],
            },
        ],
    }
    write_owned(PROXY_ROOT / 'sbconfig_server.json',
                json.dumps(config, sort_keys=True).encode(), 0o600)
    state = (
        "SERVER_IP='192.0.2.10'\n"
        "PUBLIC_KEY='G2BQUALIFICATIONPUBLICKEY0000000000000000000000'\n"
        "HY_SERVER_NAME='www.example.com'\n"
        "HY_HOPPING=FALSE\n")
    write_owned(PROXY_ROOT / 'config', state.encode(), 0o600)
    clients = PROXY_ROOT / 'clients'
    clients.mkdir(parents=True, exist_ok=True)
    os.chmod(clients, 0o700)
    return config


def write_credentials(data_dir, password=PASSWORD, entries=('127.0.0.1',),
                      owner=True):
    """Write auth.json/access.json with the REAL Python oracle classes."""
    from web.access import AccessPolicy
    from web.auth import AuthStore

    data_dir = Path(data_dir)
    data_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(data_dir, 0o700)
    store = AuthStore(str(data_dir))
    store.set_password(password)
    policy = AccessPolicy(str(data_dir))
    for entry in entries:
        policy.add(entry)
    if owner:
        pwd, grp = service_ids()
        chown_tree(data_dir, pwd.pw_uid, grp.gr_gid)
        os.chmod(data_dir, 0o700)
        for name in ('auth.json', 'access.json'):
            path = data_dir / name
            if path.exists():
                os.chown(path, pwd.pw_uid, grp.gr_gid)
                os.chmod(path, 0o600)


def start_helper(artifacts):
    """Run the real sbox-cm daemon (root) and prove its socket authority."""
    pwd, grp = service_ids()
    process = Process('sbox-cm', [sys.executable, '-I', HELPER_DIR / 'sbox-cm',
                                  'run'],
                      log_path=Path(artifacts) / 'sbox-cm.log')
    wait_until(lambda: SOCKET_PATH.exists(), 25, 'sbox-cm AF_UNIX socket')
    info = os.lstat(SOCKET_PATH)
    if not stat.S_ISSOCK(info.st_mode):
        raise LaneError('sbox-cm socket path is not a socket')
    mode = stat.S_IMODE(info.st_mode)
    if mode != 0o660:
        raise LaneError('sbox-cm socket mode %o, want 660' % mode)
    if info.st_gid != grp.gr_gid:
        raise LaneError('sbox-cm socket gid %d, want %d'
                        % (info.st_gid, grp.gr_gid))
    if info.st_uid != 0:
        raise LaneError('sbox-cm socket uid %d, want root' % info.st_uid)
    del pwd
    return process


# -------------------------------------------------- Python oracle extraction --

def _literal(node):
    if node is None:
        return None
    try:
        return ast.literal_eval(node)
    except (ValueError, SyntaxError):
        return None


def _name_or_literal(node, constants):
    value = _literal(node)
    if isinstance(value, str):
        return value
    if isinstance(node, ast.Name):
        candidate = constants.get(node.id)
        if isinstance(candidate, str):
            return candidate
    return None


def _remote_ingest_path():
    source = REMOTE_PROBE_INIT.read_text(encoding='utf-8')
    match = re.search(r'^INGEST_PATH\s*=\s*"([^"]+)"\s*$', source, re.M)
    if not match:
        raise LaneError('could not extract INGEST_PATH from %s'
                        % REMOTE_PROBE_INIT)
    return match.group(1)


def _oracle_constants(tree):
    constants = {}
    for node in tree.body:
        targets = []
        value_node = None
        if isinstance(node, ast.Assign):
            targets = [target for target in node.targets
                       if isinstance(target, ast.Name)]
            value_node = node.value
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target,
                                                            ast.Name):
            targets = [node.target]
            value_node = node.value
        if not targets:
            continue
        value = _literal(value_node)
        if value is not None:
            for target in targets:
                constants[target.id] = value
    return constants


def _path_specs(test, constants, ingest_path):
    """Turn one oracle `if` test into [('exact'|'prefix', value), ...].

    A BoolOp is walked for its path comparisons: the query-level tests in the
    oracle combine `path == ...` with `method == ...` (And) and alternatives
    with `path == ... or path.startswith(...)` (Or). The method half is not the
    dispatcher's business here; only the path shape is.
    """
    if isinstance(test, ast.BoolOp):
        specs = []
        for value in test.values:
            specs.extend(_path_specs(value, constants, ingest_path))
        return specs
    if isinstance(test, ast.Compare) and len(test.ops) == 1 and \
            isinstance(test.left, ast.Name) and test.left.id == 'path':
        op = test.ops[0]
        comparator = test.comparators[0]
        if isinstance(op, ast.Eq):
            value = _name_or_literal(comparator, constants)
            if value is None and isinstance(comparator, ast.Name):
                if comparator.id == 'REMOTE_INGEST_PATH':
                    value = ingest_path
            if isinstance(value, str):
                return [('exact', value)]
        if isinstance(op, ast.In):
            values = _literal(comparator)
            if isinstance(values, (tuple, list)) and \
                    all(isinstance(item, str) for item in values):
                return [('exact', item) for item in values]
            if isinstance(comparator, ast.Name):
                mapping = constants.get(comparator.id)
                if isinstance(mapping, dict):
                    return [('exact', key) for key in mapping]
    if isinstance(test, ast.Call) and isinstance(test.func, ast.Attribute):
        func = test.func
        if func.attr == 'startswith' and isinstance(func.value, ast.Name) and \
                func.value.id == 'path' and test.args:
            value = _name_or_literal(test.args[0], constants)
            if isinstance(value, str):
                return [('prefix', value)]
    return []


def _call_name(node):
    if not isinstance(node, ast.Call):
        return ''
    func = node.func
    if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
        if func.value.id == 'self':
            return func.attr
    return ''


def _keyword_literal(call, name, constants):
    for keyword in call.keywords:
        if keyword.arg == name:
            value = _literal(keyword.value)
            if value is None and isinstance(keyword.value, ast.Name):
                value = constants.get(keyword.value.id)
            return value
    return None


def _merge_gate(target, source):
    for key in ('session', 'csrf', 'stepup'):
        target[key] = target[key] or source[key]


def _apply_statement(summary, stmt, constants):
    """Apply one top-level statement's gate/kind effect to `summary`."""
    if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
        call = stmt.value
        name = _call_name(call)
        if name == '_method_not_allowed':
            summary['kind'] = 'method_error'
            allowed = _keyword_literal(call, 'allowed', constants)
            summary['allow'] = allowed if isinstance(allowed, str) else \
                constants.get('SUPPORTED_METHODS', ALLOW_ALL)
        elif name == '_require_session':
            summary['session'] = True
            summary['csrf'] = summary['csrf'] or \
                bool(_keyword_literal(call, 'csrf', constants) is True)
        elif name == '_require_csrf_actor':
            summary['session'] = True
            summary['csrf'] = True
        elif name == '_require_step_up':
            summary['session'] = True
            summary['csrf'] = True
            summary['stepup'] = True
    return summary


def _summarize(stmts, constants, prefix=None):
    """Summarize a clause body; also collect nested suffix method-errors."""
    summary = {'kind': 'dispatch', 'allow': None, 'session': False,
               'csrf': False, 'stepup': False}
    nested_errors = []
    for stmt in stmts:
        if isinstance(stmt, ast.Expr):
            _apply_statement(summary, stmt, constants)
            continue
        if isinstance(stmt, ast.If):
            suffix = _suffix_literal(stmt.test, constants)
            if prefix is not None and suffix is not None:
                inner, _more = _summarize(stmt.body, constants)
                if inner['kind'] == 'method_error':
                    nested_errors.append((prefix + suffix, inner['allow']))
                    continue
            inner, more = _summarize(stmt.body, constants, prefix)
            _merge_gate(summary, inner)
            nested_errors.extend(more)
            if stmt.orelse:
                other, more = _summarize(stmt.orelse, constants, prefix)
                _merge_gate(summary, other)
                nested_errors.extend(more)
            continue
        if isinstance(stmt, (ast.For, ast.While, ast.With, ast.Try)):
            body = getattr(stmt, 'body', [])
            inner, more = _summarize(body, constants, prefix)
            _merge_gate(summary, inner)
            nested_errors.extend(more)
    return summary, nested_errors


def _suffix_literal(test, constants):
    if isinstance(test, ast.Compare) and len(test.ops) == 1 and \
            isinstance(test.left, ast.Name) and test.left.id == 'suffix' and \
            isinstance(test.ops[0], ast.Eq):
        value = _name_or_literal(test.comparators[0], constants)
        if isinstance(value, str):
            return value
    return None


def _op_route_assignment(stmt, constants):
    """Detect `op = DICT.get(path)` / `op = DICT[path]`; return (op, DICT)."""
    if not isinstance(stmt, ast.Assign) or len(stmt.targets) != 1 or \
            not isinstance(stmt.targets[0], ast.Name):
        return None
    value = stmt.value
    name = stmt.targets[0].id
    if isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute) and \
            value.func.attr == 'get' and isinstance(value.func.value, ast.Name):
        mapping = constants.get(value.func.value.id)
        if isinstance(mapping, dict) and value.args and \
                isinstance(value.args[0], ast.Name) and value.args[0].id == 'path':
            return name, mapping
    if isinstance(value, ast.Subscript) and isinstance(value.value, ast.Name):
        mapping = constants.get(value.value.id)
        if isinstance(mapping, dict) and isinstance(value.slice, ast.Name) and \
                value.slice.id == 'path':
            return name, mapping
    return None


def _is_op_not_none(test, op_name):
    if isinstance(test, ast.Compare) and len(test.ops) == 1 and \
            isinstance(test.left, ast.Name) and test.left.id == op_name:
        op = test.ops[0]
        if isinstance(op, (ast.IsNot, ast.NotEq)):
            comparator = test.comparators[0]
            if isinstance(comparator, ast.Constant) and comparator.value is None:
                return True
    return False


def _summarize_for_op(stmts, op_name, op_value, constants):
    """Summarize the branch that applies to `op == op_value`."""
    summary = {'kind': 'dispatch', 'allow': None, 'session': False,
               'csrf': False, 'stepup': False}
    for stmt in stmts:
        if isinstance(stmt, ast.Expr):
            _apply_statement(summary, stmt, constants)
            continue
        if isinstance(stmt, ast.If):
            literal = _name_or_literal(
                stmt.test.comparators[0], constants) if (
                    isinstance(stmt.test, ast.Compare) and len(stmt.test.ops) == 1
                    and isinstance(stmt.test.left, ast.Name)
                    and stmt.test.left.id == op_name
                    and isinstance(stmt.test.ops[0], ast.Eq)) else None
            if isinstance(literal, str):
                branch = stmt.body if literal == op_value else stmt.orelse
                inner, _ = _summarize_for_op(branch, op_name, op_value,
                                             constants)
                _merge_gate(summary, inner)
                if inner['kind'] == 'method_error':
                    summary['kind'] = 'method_error'
                    summary['allow'] = inner['allow']
                continue
            inner, _ = _summarize(stmt.body, constants)
            _merge_gate(summary, inner)
            if stmt.orelse:
                other, _ = _summarize(stmt.orelse, constants)
                _merge_gate(summary, other)
    return summary, []


def _op_route_assignment_in(stmts, constants):
    for stmt in stmts:
        assignment = _op_route_assignment(stmt, constants)
        if assignment is not None:
            return assignment
    return None


def _clauses(function, constants, ingest_path):
    """Extract the ordered route clauses of one oracle handler function."""
    clauses = []
    pending = None
    for stmt in function.body:
        assignment = _op_route_assignment(stmt, constants)
        if assignment is not None:
            pending = assignment
            continue
        if not isinstance(stmt, ast.If):
            continue
        specs = _path_specs(stmt.test, constants, ingest_path)
        op_name = None
        op_map = None
        if not specs and pending is not None and \
                _is_op_not_none(stmt.test, pending[0]):
            op_name, op_map = pending
            specs = [('exact', path) for path in op_map]
        if op_map is None and specs:
            # The P6 clause selects the operation INSIDE the path test
            # (`op = P6_ROUTES[path]` then `if op == "probe.list": ...`), so the
            # gate must be chosen per operation from that nested branch.
            inner = _op_route_assignment_in(stmt.body, constants)
            if inner is not None and inner[1] is not None:
                op_name, op_map = inner
        if not specs:
            continue
        prefix = specs[0][1] if specs[0][0] == 'prefix' else None
        nested_errors = []
        if op_map is not None:
            entries = []
            for spec_kind, spec_value in specs:
                if spec_kind != 'exact':
                    continue
                operation = op_map.get(spec_value)
                summary, _ = _summarize_for_op(stmt.body, op_name, operation,
                                               constants)
                entries.append((spec_kind, spec_value, summary))
        else:
            summary, nested_errors = _summarize(stmt.body, constants, prefix)
            entries = [(kind, value, summary) for kind, value in specs]
        for kind, value, summary in entries:
            clauses.append({'kind': kind, 'value': value,
                            'summary': dict(summary)})
        for path, allow in nested_errors:
            clauses.append({'kind': 'exact', 'value': path,
                            'summary': {'kind': 'method_error', 'allow': allow,
                                        'session': False, 'csrf': False,
                                        'stepup': False}})
    return clauses


def _find_class(tree, name):
    for node in tree.body:
        if isinstance(node, ast.ClassDef) and node.name == name:
            return node
    raise LaneError('oracle class %s not found' % name)


def _find_method(class_node, name):
    for node in class_node.body:
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return node
    raise LaneError('oracle method %s not found' % name)


def extract_python_oracle(server_py=SERVER_PY):
    """Mechanically extract the oracle's dispatch surface from server.py."""
    source = Path(server_py).read_text(encoding='utf-8')
    tree = ast.parse(source)
    constants = _oracle_constants(tree)
    for required in ('STATIC_ROUTES', 'MUTATION_ROUTES', 'P6_ROUTES',
                     'SUPPORTED_METHODS'):
        if required not in constants:
            raise LaneError('oracle constant %s not found as a literal'
                            % required)
    ingest_path = _remote_ingest_path()
    klass = _find_class(tree, ORACLE_HANDLER_CLASS)
    get_clauses = _clauses(_find_method(klass, '_route_get'), constants,
                           ingest_path)
    post_clauses = _clauses(_find_method(klass, '_route_post'), constants,
                            ingest_path)
    recovery_clauses = _clauses(_find_method(klass, '_recovery_route'),
                                constants, ingest_path)

    get_routes = {}
    get_prefixes = []
    for clause in get_clauses:
        if clause['kind'] == 'exact':
            get_routes.setdefault(clause['value'], clause['summary'])
        else:
            get_prefixes.append(clause)
    post_routes = {}
    post_prefixes = []
    for clause in post_clauses:
        if clause['kind'] == 'exact':
            post_routes.setdefault(clause['value'], clause['summary'])
        else:
            post_prefixes.append(clause)
    recovery_get = set()
    recovery_post = None
    for clause in recovery_clauses:
        if clause['kind'] != 'exact':
            continue
        if clause['value'] == ingest_path:
            continue
        if clause['value'].startswith('/api/v1/'):
            recovery_post = clause['value']
        else:
            recovery_get.add(clause['value'])

    static_routes = sorted(constants['STATIC_ROUTES'])
    for path in static_routes:
        get_routes.setdefault(path, {'kind': 'dispatch', 'allow': None,
                                     'session': False, 'csrf': False,
                                     'stepup': False})
    for path in sorted(recovery_get):
        get_routes.setdefault(path, {'kind': 'dispatch', 'allow': None,
                                     'session': False, 'csrf': False,
                                     'stepup': False})
    if recovery_post is not None:
        post_routes.setdefault(recovery_post, {'kind': 'dispatch',
                                               'allow': None, 'session': False,
                                               'csrf': False, 'stepup': False})
    return {
        'source': str(server_py),
        'constants': {
            'STATIC_ROUTES': constants['STATIC_ROUTES'],
            'MUTATION_ROUTES': constants['MUTATION_ROUTES'],
            'P6_ROUTES': constants['P6_ROUTES'],
            'SUPPORTED_METHODS': constants['SUPPORTED_METHODS'],
        },
        'remote_ingest_path': ingest_path,
        'get': get_routes,
        'get_prefixes': get_prefixes,
        'post': post_routes,
        'post_prefixes': post_prefixes,
        'oracle_strings': _oracle_handler_strings(klass),
    }


def _oracle_handler_strings(class_node):
    strings = set()
    for node in ast.walk(class_node):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            strings.add(node.value)
    return strings


def go_path_candidates(dispatch_go=DISPATCH_GO, routes_go=ROUTES_GO):
    """Extract the Go source's route literals as probe candidates."""
    literals = set()
    for path in (dispatch_go, routes_go):
        source = Path(path).read_text(encoding='utf-8')
        for match in re.finditer(r'"([^"\n\\]*)"', source):
            value = match.group(1)
            if value.startswith('/') and ' ' not in value and \
                    '{' not in value and '}' not in value:
                literals.add(value)
    cleaned = set()
    for value in literals:
        if value != '/' and value.endswith('/'):
            value = value.rstrip('/')
            if not value:
                continue
        cleaned.add(value)
    return cleaned


def _route_summary_to_json(summary):
    return {'kind': summary['kind'], 'allow': summary['allow'],
            'session': summary['session'], 'csrf': summary['csrf'],
            'stepup': summary['stepup']}


def build_python_model(oracle):
    model = {'get': {}, 'post': {}}
    for path, summary in oracle['get'].items():
        model['get'][path] = _route_summary_to_json(summary)
    for path, summary in oracle['post'].items():
        model['post'][path] = _route_summary_to_json(summary)
    model['get_prefixes'] = [
        {'prefix': clause['value'],
         'summary': _route_summary_to_json(clause['summary'])}
        for clause in oracle['get_prefixes']]
    model['post_prefixes'] = [
        {'prefix': clause['value'],
         'summary': _route_summary_to_json(clause['summary'])}
        for clause in oracle['post_prefixes']]
    return model


def expected_route(model, method, path):
    exact = model[method].get(path)
    if exact is not None:
        return exact
    for entry in model[method + '_prefixes']:
        if path.startswith(entry['prefix']):
            return entry['summary']
    return None


def candidate_paths(oracle, model):
    paths = set(oracle['constants']['STATIC_ROUTES'])
    paths.update(oracle['constants']['MUTATION_ROUTES'])
    paths.update(oracle['constants']['P6_ROUTES'])
    paths.update(model['get'])
    paths.update(model['post'])
    paths.update(go_path_candidates())
    paths.update({
        '/',
        '/recovery',
        '/favicon.svg',
        '/static/app.js',
        '/static/style.css',
        '/api/v1/session',
        '/api/v1/snapshot',
        '/api/v1/stream',
        '/api/v1/whitelist',
        '/api/v1/management/status',
        '/api/v1/clients',
        '/api/v1/clients/convergence',
        '/api/v1/diagnostics/timeline',
        '/api/v1/incidents',
        '/api/v1/incidents/1',
        '/api/v1/incidents/1/host-evidence',
        '/api/v1/incidents/1/remote-probes',
        '/api/v1/incidents/rearm',
        '/api/v1/evidence',
        '/api/v1/markers',
        '/api/v1/clients/export',
        '/api/v1/session/activity',
        '/api/v1/step-up',
        '/api/v1/login',
        '/api/v1/logout',
        '/api/v1/password',
        '/api/v1/recovery',
        '/api/v1/recovery/rotate',
        '/api/v1/whitelist/remove',
        '/api/v1/management/activate',
        '/api/v1/management/deactivate',
        '/api/v1/clients/add',
        '/api/v1/clients/delete',
        '/api/v1/clients/probes/list',
        '/api/v1/clients/probes/enroll',
        '/api/v1/clients/probes/revoke',
        '/api/v1/clients/probes/resume',
        '/api/v1/clients/bundle',
        '/api/v1/clients/windows',
        '/api/v1/clients/windows-bundle',
        '/api/v1/clients/quality-bundle',
        oracle['remote_ingest_path'],
        '/api/v1/no-such-route',
    })
    return sorted(path for path in paths if path.startswith('/'))


# --------------------------------------------------------------- live surface --

def _classify(method, path, status, headers, raw, ingest_path):
    try:
        payload = json.loads(raw) if raw else {}
    except ValueError:
        payload = {}
    error = token_of(payload)
    allow = headers.get('allow', '')
    if status == 405:
        return {'kind': 'method_error', 'status': status, 'allow': allow,
                'error': error}
    if status == 404 and error == 'not found':
        if method == 'POST' and path == ingest_path:
            return {'kind': 'dormant_dispatch', 'status': status,
                    'allow': allow, 'error': error,
                    'note': 'DARK ingest answers 404 "not found" by design; '
                            'the oracle behaves identically when its ingest '
                            'plane is unconfigured'}
        return {'kind': 'absent', 'status': status, 'allow': allow,
                'error': error}
    return {'kind': 'dispatch', 'status': status, 'allow': allow,
            'error': error}


def probe_surface(anon, path, ingest_path):
    status, headers, raw = anon.request('GET', path)
    observed = {'get': _classify('GET', path, status, headers, raw,
                                 ingest_path)}
    status, headers, raw = anon.request('POST', path, body={})
    observed['post'] = _classify('POST', path, status, headers, raw,
                                 ingest_path)
    return observed


def compare_surface(lane, oracle, model, paths, anon, auth, log):
    ingest_path = oracle['remote_ingest_path']
    rows = []
    deviations = []
    for path in paths:
        observed = probe_surface(anon, path, ingest_path)
        for method in ('GET', 'POST'):
            expected = expected_route(model, method.lower(), path)
            actual = observed[method.lower()]
            row = {'path': path, 'method': method,
                   'expected': (None if expected is None else expected),
                   'observed': actual}
            if expected is None:
                # Only the static recovery shell is routed without appearing in
                # the two route handlers; everything else must be absent.
                ok = actual['kind'] == 'absent'
                row['verdict'] = 'PASS' if ok else 'FAIL'
                if not ok:
                    row['note'] = ('the Go service dispatches a path the Python '
                                   'oracle does not route')
                rows.append(row)
                lane.add('route-set %s %s' % (method, path), ok,
                         'observed %r' % (actual,))
                continue
            if expected['kind'] == 'method_error':
                ok = (actual['kind'] == 'method_error' and
                      actual['allow'] == expected['allow'])
                if not ok:
                    row['verdict'] = 'FAIL'
                    row['note'] = 'method closure mismatch'
                else:
                    row['verdict'] = 'PASS'
                lane.add('method-closure %s %s' % (method, path), ok,
                         'expected 405 Allow %r, observed %r'
                         % (expected['allow'], actual))
                rows.append(row)
                continue
            # expected dispatch
            if actual['kind'] == 'method_error':
                ok = False
                row['note'] = 'the oracle dispatches this method but Go answers 405'
            elif actual['kind'] == 'absent':
                ok = False
                row['note'] = 'the oracle dispatches this route but Go answers absent'
            else:
                ok = True
                if actual['kind'] == 'dormant_dispatch':
                    row['note'] = actual.get('note', '')
            row['verdict'] = 'PASS' if ok else 'FAIL'
            rows.append(row)
            lane.add('route-set %s %s' % (method, path), ok,
                     'expected dispatch, observed %r' % (actual,))

    # Gate parity from the oracle's own metadata. A gate is checked exactly as
    # the oracle declares it, and the oracle's declaration comes from the AST
    # extraction above -- not from a hand-written expectation table.
    checked = set()
    for method in ('get', 'post'):
        for path in paths:
            expected = expected_route(model, method, path)
            if expected is None or expected['kind'] != 'dispatch':
                continue
            key = (method, path)
            if key in checked:
                continue
            checked.add(key)
            if method == 'get':
                status, headers, raw = anon.request('GET', path)
                error = token_of(_json_or_empty(raw))
                if expected['session']:
                    lane.add('session-gate GET %s' % path,
                             status == 401 and error == 'login required',
                             'status=%s error=%r' % (status, error))
                else:
                    lane.add('no-session-gate GET %s' % path, status != 401,
                             'status=%s (an un-gated oracle route answered 401)'
                             % status)
                continue
            # POST: anonymous request must hit the session gate when declared.
            status, headers, raw = anon.request('POST', path, body={})
            error = token_of(_json_or_empty(raw))
            if expected['session']:
                lane.add('session-gate POST %s' % path,
                         status == 401 and error == 'login required',
                         'status=%s error=%r' % (status, error))
            # Cross-origin: every browser POST except the machine-ingest and
            # the pre-whitelist recovery route is origin-gated.
            if path not in (ingest_path, '/api/v1/recovery'):
                status, headers, raw = anon.request(
                    'POST', path, body={},
                    headers={'Origin': 'https://evil.example'})
                error = token_of(_json_or_empty(raw))
                lane.add('cross-origin POST %s' % path,
                         status == 403 and
                         error == 'cross-origin request rejected',
                         'status=%s error=%r' % (status, error))
            if expected['csrf']:
                status, headers, raw = auth.request('POST', path, body={},
                                                    csrf=False)
                error = token_of(_json_or_empty(raw))
                lane.add('csrf-gate POST %s' % path,
                         status == 403 and
                         error == 'missing or invalid CSRF token',
                         'status=%s error=%r' % (status, error))
                if path != '/api/v1/logout':
                    # A successful logout revokes the session this probe walk
                    # is holding; its positive CSRF direction is exercised by
                    # the real-operations stage at the end of the lane instead.
                    status, headers, raw = auth.request('POST', path, body={})
                    error = token_of(_json_or_empty(raw))
                    lane.add('csrf-pass POST %s' % path,
                             not (status == 403 and
                                  error == 'missing or invalid CSRF token'),
                             'with a session CSRF token the gate still refused: '
                             'status=%s error=%r' % (status, error))
            if expected['stepup']:
                # The login event grants session-wide authorization (Issue #67),
                # so a live session cannot present an expired step-up at this
                # surface; the gate's NEGATIVE direction is covered by the
                # monitorweb unit tests. Here the positive direction must be
                # observable: the request must pass the gate, not 401
                # reauth_required.
                status, headers, raw = auth.request('POST', path, body={})
                error = token_of(_json_or_empty(raw))
                lane.add('step-up-gate POST %s' % path,
                         not (status == 401 and error == 'reauth_required'),
                         'status=%s error=%r' % (status, error))

    # The uniform method wall. The oracle aliases every unimplemented verb to
    # the same 405 + Allow answer; HEAD is deliberately NOT in this list because
    # the oracle does not alias it (BaseHTTPRequestHandler's own 501 fallback),
    # which is recorded as a separate informational deviation below.
    for verb in METHOD_CLOSURE_VERBS:
        for path in paths:
            status, headers, raw = anon.request(verb, path)
            allow = headers.get('allow', '')
            lane.add('method-wall %s %s' % (verb, path),
                     status == 405 and allow == ALLOW_ALL,
                     'status=%s Allow=%r' % (status, allow))
    status, headers, _raw = anon.request('HEAD', '/api/v1/session')
    deviations.append({
        'kind': 'head_method_closure',
        'oracle': 'BaseHTTPRequestHandler answers 501 for HEAD (do_HEAD is not '
                  'aliased in server.py)',
        'go': 'uniform 405 Allow: GET, POST (routes.go:233-237)',
        'classification': 'documented-by-design deviation; not registered in '
                          'docs §2.1, recorded here for the qualification '
                          'report. HEAD is deliberately excluded from the '
                          'method-wall PASS/FAIL loop.',
        'observed_status': status,
        'observed_allow': headers.get('allow', ''),
    })
    return rows, deviations


def _json_or_empty(raw):
    try:
        return json.loads(raw) if raw else None
    except ValueError:
        return None


def error_text_checks(lane, oracle, auth):
    """Compare the read-family error tokens with the oracle vocabulary.

    The checkpoint's registered deviations are allowed ONLY for the listed
    route/method pairs; any other token difference is a FAIL.
    """
    oracle_strings = oracle['oracle_strings']
    # `oracle_strings` only holds the literals the clause extractor needed (dicts,
    # route names). The closed error vocabulary is emitted as plain string
    # literals inside handler helpers, so search the oracle SOURCE for the exact
    # quoted token as well. A token that exists in neither place is a Go-invented
    # token and must go through REGISTERED_DEVIATIONS.
    try:
        oracle_source_text = SERVER_PY.read_text(encoding='utf-8',
                                                 errors='replace')
    except OSError:
        oracle_source_text = ''
    probes = [
        ('GET', '/api/v1/evidence', None, 'invalid_section'),
        ('GET', '/api/v1/evidence?section=samples', None, 'invalid_subject'),
        ('GET', '/api/v1/evidence?section=samples&incident_id=999999', None,
         'incident_not_found'),
        ('GET', '/api/v1/evidence?section=samples&marker_id=999999', None,
         'marker_not_found'),
        ('GET', '/api/v1/incidents?state=bogus', None, 'invalid_state'),
        ('GET', '/api/v1/incidents?limit=0', None, 'invalid_limit'),
        ('GET', '/api/v1/markers?limit=0', None, 'invalid_limit'),
        ('GET', '/api/v1/incidents/999999', None, 'incident_not_found'),
        ('GET', '/api/v1/incidents/xyz', None, 'incident_not_found'),
    ]
    rows = []
    for method, path, body, expected in probes:
        status, _headers, payload, raw = auth.json_request(method, path, body)
        observed = token_of(payload)
        in_oracle = expected in oracle_strings or \
            ('"%s"' % expected) in oracle_source_text or \
            ("'%s'" % expected) in oracle_source_text
        registration = REGISTERED_DEVIATIONS.get((method, _bare_path(path)))
        if observed == expected:
            verdict = 'PASS'
        elif registration and observed in REGISTERED_GO_INVENTED_TOKENS:
            verdict = 'PASS_REGISTERED_DEVIATION'
        else:
            verdict = 'FAIL'
        rows.append({'method': method, 'path': path, 'status': status,
                     'expected_oracle_token': expected,
                     'observed_go_token': observed,
                     'expected_token_present_in_oracle_source': in_oracle,
                     'registered_deviation': registration or '',
                     'verdict': verdict})
        lane.add('error-text %s %s' % (method, path),
                 verdict != 'FAIL' and in_oracle,
                 'expected=%r observed=%r oracle_source_has_expected=%s '
                 'registered=%s' % (expected, observed, in_oracle,
                                    bool(registration)))
    return rows


def _bare_path(path):
    return path.split('?', 1)[0]


# ---------------------------------------------------- real successful operations --

def _expect(lane, name, condition, detail=''):
    return lane.check(name, condition, detail)


def _poll_management(lane, client, *, want_active, timeout=20):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        status, _headers, payload, raw = client.json_request(
            'GET', '/api/v1/management/status')
        last = (status, payload)
        data = (payload or {}).get('data') or {}
        helper = data.get('helper') or {}
        if status == 200 and helper.get('degraded') is False and \
                helper.get('reconcile') == 'clean' and \
                (want_active is None or
                 (data.get('management_active') is True) == want_active):
            return status, payload
        time.sleep(0.25)
    raise LaneError('management plane never became fresh (want_active=%s); '
                    'last=%r' % (want_active, last))


def real_operations(lane, client, anon, port, artifacts, oracle):
    """Exercise the mounted families with REAL success paths."""
    ingest_path = oracle['remote_ingest_path']
    results = {}

    status, _headers, document, raw = anon.json_request('GET',
                                                        '/api/v1/session')
    _expect(lane, 'session-anonymous 200', status == 200,
            'status=%s' % status)
    _expect(lane, 'session-anonymous authenticated=false',
            document.get('authenticated') is False, document)
    _expect(lane, 'session-anonymous password_configured=true',
            document.get('password_configured') is True, document)
    _expect(lane, 'session-anonymous monitor_running=true',
            document.get('monitor_running') is True, document)
    results['session_anonymous'] = document

    # Snapshot: the broker publishes a READ-TIME view even while the collector
    # is DARK; web_status says STALE. A 503 here means no publication yet and is
    # polled, then a missing 200 is a FAIL (the dashboard cannot log in without
    # it -- see app.js startDashboard).
    deadline = time.monotonic() + 25
    snapshot = None
    while time.monotonic() < deadline:
        status, _headers, payload, raw = client.json_request(
            'GET', '/api/v1/snapshot')
        if status == 200:
            snapshot = payload
            break
        time.sleep(0.25)
    _expect(lane, 'snapshot 200 (degraded read is still a real read)',
            status == 200 and isinstance(payload, dict),
            'status=%s body=%r' % (status, raw[:300]))
    if status == 200:
        _expect(lane, 'snapshot carries snapshot_version',
                'snapshot_version' in payload, payload)
        _expect(lane, 'snapshot carries web_status',
                payload.get('web_status') in ('HEALTHY', 'STALE'), payload)
    results['snapshot'] = snapshot

    document = login(client)
    _expect(lane, 'login grants an authenticated session',
            document.get('authenticated') is True, document)
    _expect(lane, 'login grants session-wide step-up',
            document.get('step_up_active') is True, document)
    _expect(lane, 'session exposes csrf_token',
            isinstance(document.get('csrf_token'), str) and
            len(document['csrf_token']) >= 16, document)
    _expect(lane, 'session probe reports the monitor version',
            document.get('version') == MONITOR_VERSION, document)
    results['session_authenticated'] = document

    # Real read: the SSE stream answers its retry line and a snapshot frame.
    sse = read_sse(port, client.cookie)
    _expect(lane, 'stream answers retry: 3000', 'retry: 3000' in sse,
            sse[:300])
    _expect(lane, 'stream emits an event: snapshot frame',
            'event: snapshot' in sse, sse[-600:])
    results['stream_head'] = sse[:2000]

    # Snapshot gate: an unauthenticated read is refused before the payload.
    status, _headers, payload, _raw = anon.json_request('GET',
                                                        '/api/v1/snapshot')
    _expect(lane, 'snapshot requires a session',
            status == 401 and token_of(payload) == 'login required',
            'status=%s body=%r' % (status, payload))

    status, status_document = _poll_management(
        lane, client, want_active=None)
    _expect(lane, 'management/status 200', status == 200, status_document)
    data = status_document.get('data') or {}
    _expect(lane, 'management/status data is a closed projection',
            set(data).issubset({'management_state', 'management_active',
                                'helper', 'lock', 'last_transaction'}), data)
    results['management_status_initial'] = status_document

    # The surface walk exercises the toggle routes too, so the plane may be in
    # either state here. Start from a KNOWN inactive state with a REAL
    # deactivate write when needed, then prove the activate write.
    if data.get('management_active') is True:
        status, _headers, payload, raw = client.json_request(
            'POST', '/api/v1/management/deactivate', {})
        _expect(lane, 'management/deactivate 200', status == 200, raw[:400])
        _poll_management(lane, client, want_active=False)

    status, _headers, payload, raw = client.json_request(
        'POST', '/api/v1/management/activate', {})
    _expect(lane, 'management/activate 200', status == 200, raw[:400])
    _expect(lane, 'management/activate reports active',
            ((payload or {}).get('data') or {}).get('management_state')
            == 'active', payload)
    _poll_management(lane, client, want_active=True)
    results['management_activate'] = payload

    # clients + convergence after a real activate.
    deadline = time.monotonic() + 15
    clients = None
    while time.monotonic() < deadline:
        status, _headers, payload, raw = client.json_request(
            'GET', '/api/v1/clients')
        if status == 200:
            clients = payload
            break
        time.sleep(0.25)
    _expect(lane, 'clients list 200', status == 200, raw[:400])
    names = []
    if isinstance(clients, dict):
        names = [row.get('name') for row in
                 ((clients.get('data') or {}).get('clients') or [])]
    _expect(lane, 'clients list contains the lab client and legacy',
            CLIENT_NAME in names and RESERVED_NAME in names, names)
    results['clients'] = clients

    status, _headers, payload, raw = client.json_request(
        'GET', '/api/v1/clients/convergence')
    _expect(lane, 'clients/convergence 200', status == 200, raw[:400])
    _expect(lane, 'clients/convergence is all-or-nothing fresh',
            (payload or {}).get('status', {}).get('transport') == 'fresh' and
            (payload or {}).get('clients', {}).get('transport') == 'fresh',
            payload)
    results['convergence'] = payload

    status, _headers, timeline, raw = client.json_request(
        'GET', '/api/v1/diagnostics/timeline')
    _expect(lane, 'diagnostics/timeline 200', status == 200, raw[:400])
    expected_keys = {'history', 'samples', 'device_states', 'probe_rows',
                     'probes', 'incident_runtime', 'truncated', 'limit'}
    if status == 200:
        _expect(lane, 'timeline key set is the closed projection',
                set(timeline) == expected_keys, sorted(timeline))
    results['timeline'] = timeline

    status, _headers, incidents, raw = client.json_request(
        'GET', '/api/v1/incidents')
    _expect(lane, 'incidents list 200', status == 200, raw[:400])
    if status == 200:
        _expect(lane, 'incidents envelope is closed',
                set(incidents).issuperset({'incidents', 'runtime', 'history',
                                           'truncated', 'limit'}), incidents)
    results['incidents'] = incidents

    # A REAL marker write (local evidence, full step-up chain after login).
    status, _headers, marker, raw = client.json_request(
        'POST', '/api/v1/markers', {'kind': 'operator_event'})
    _expect(lane, 'markers write 200', status == 200, raw[:400])
    marker_id = (marker or {}).get('marker_id')
    _expect(lane, 'markers write returns a positive marker_id',
            isinstance(marker_id, int) and marker_id >= 1, marker)
    results['marker_write'] = marker

    status, _headers, markers, raw = client.json_request(
        'GET', '/api/v1/markers')
    _expect(lane, 'markers list 200', status == 200, raw[:400])
    marker_rows = (markers or {}).get('markers') or []
    _expect(lane, 'markers list contains the row just written',
            any(row.get('marker_id') == marker_id for row in marker_rows),
            marker_rows)
    labels = {row.get('kind'): row.get('label') for row in marker_rows}
    _expect(lane, 'marker label projection is the closed map',
            labels.get('operator_event') == 'Operator-observed event', labels)
    results['markers'] = markers

    # A REAL subject-bound evidence read over the marker's +/-900s window.
    status, _headers, evidence, raw = client.json_request(
        'GET', '/api/v1/evidence?section=samples&marker_id=%s' % marker_id)
    _expect(lane, 'evidence 200 for the written marker',
            status == 200, raw[:400])
    if status == 200:
        _expect(lane, 'evidence subject is the marker',
                (evidence.get('subject') or {}).get('type') == 'marker' and
                (evidence.get('subject') or {}).get('id') == marker_id,
                evidence)
        window = evidence.get('window') or {}
        _expect(lane, 'evidence window is server-derived (+/-900s)',
                isinstance(window.get('start_epoch'), (int, float)) and
                isinstance(window.get('end_epoch'), (int, float)),
                evidence)
    results['evidence'] = evidence

    # A REAL read-only attachment delivery through the management lock.
    status, headers, raw = client.request('POST', '/api/v1/clients/export',
                                          {'name': CLIENT_NAME})
    _expect(lane, 'clients/export 200', status == 200, raw[:300])
    _expect(lane, 'clients/export is a YAML attachment',
            'yaml' in headers.get('content-type', '') and
            b'proxies:' in raw and b'mixed-port:' in raw,
            'content-type=%r body=%r' % (headers.get('content-type'),
                                         raw[:200]))
    (Path(artifacts) / 'export-event-pc.yaml').write_bytes(raw)
    results['export'] = {'bytes': len(raw),
                         'sha256': sha256_bytes(raw),
                         'content_type': headers.get('content-type', '')}

    # A REAL P6 probe list (session + CSRF only by product contract).
    status, _headers, payload, raw = client.json_request(
        'POST', '/api/v1/clients/probes/list', {'name': CLIENT_NAME})
    _expect(lane, 'p6 probe.list 200', status == 200, raw[:400])
    devices = ((payload or {}).get('data') or {}).get('devices')
    _expect(lane, 'p6 probe.list returns the closed device list',
            isinstance(devices, list) and len(devices) <= 64, payload)
    _expect(lane, 'p6 probe.list leaks no secret field',
            'secret' not in json.dumps(payload), payload)
    results['probe_list'] = payload

    # Explicit session activity renewal (bounded body, CSRF).
    status, _headers, payload, raw = client.json_request(
        'POST', '/api/v1/session/activity', {})
    _expect(lane, 'session/activity 200', status == 200, raw[:300])
    _expect(lane, 'session/activity reports a remaining idle budget',
            isinstance((payload or {}).get('idle_remaining_seconds'),
                       (int, float)), payload)
    results['session_activity'] = payload

    # Explicit step-up (password re-verification) on the same session.
    status, _headers, payload, raw = client.json_request(
        'POST', '/api/v1/step-up', {'password': PASSWORD})
    _expect(lane, 'explicit step-up 200', status == 200, raw[:300])
    _expect(lane, 'explicit step-up reports its window',
            isinstance((payload or {}).get('expires_in'), (int, float)),
            payload)
    results['step_up'] = payload

    # DARK ingest: the route is mounted, unconfigured, and answers exactly what
    # the oracle answers in the same state (a plain 404 "not found").
    status, _headers, payload, raw = anon.json_request(
        'POST', ingest_path, {})
    _expect(lane, 'DARK ingest answers the oracle 404',
            status == 404 and token_of(payload) == 'not found',
            'status=%s body=%r' % (status, payload))
    results['ingest_dark'] = {'status': status}

    # Logout and the revocation hand-off.
    status, _headers, payload, raw = client.json_request(
        'POST', '/api/v1/logout', {})
    _expect(lane, 'logout 200', status == 200, raw[:300])
    status, _headers, payload, _raw = client.json_request(
        'GET', '/api/v1/session')
    _expect(lane, 'logged-out session probe is anonymous',
            status == 200 and (payload or {}).get('authenticated') is False,
            payload)
    results['logout'] = {'status': status}
    return results


# ------------------------------------------------------------------ lab setup --

def publish_static(source):
    """Publish the existing dashboard shell where sboxweb can read it.

    The checked-out `monitor-v2/web/static` tree lives under the runner's private
    home; the service (uid sboxweb) cannot read it, and the only symptom is a
    refused start naming one asset. Copy the SAME files unchanged to a root-owned
    0755 path; the lane still serves the existing shell, it does not rebuild it.
    """
    runtime = Path('/usr/local/libexec/g2b-business')
    runtime.mkdir(parents=True, exist_ok=True)
    os.chmod(runtime, 0o755)
    os.chown(runtime, 0, 0)
    target = runtime / 'static'
    if target.exists():
        shutil.rmtree(target)
    shutil.copytree(Path(source), target)
    for path in [target, *target.rglob('*')]:
        meta = os.lstat(path)
        if stat.S_ISDIR(meta.st_mode):
            os.chmod(path, 0o755)
            os.chown(path, 0, 0)
        elif stat.S_ISREG(meta.st_mode):
            os.chmod(path, 0o644)
            os.chown(path, 0, 0)
    return target


def publish_one(source):
    """Copy one binary to the root-owned 0755 runtime directory."""
    runtime = Path('/usr/local/libexec/g2b-business')
    runtime.mkdir(parents=True, exist_ok=True)
    os.chmod(runtime, 0o755)
    os.chown(runtime, 0, 0)
    source = Path(source)
    target = runtime / source.name
    shutil.copyfile(source, target)
    os.chown(target, 0, 0)
    os.chmod(target, 0o755)
    return target


def publish_binaries(monitor_bin, engine_bin):
    """Copy the two binaries where the unprivileged runtime can execute them.

    The workflow builds into $RUNNER_TEMP, which lives under the runner's private
    home and is NOT traversable by sboxweb. A service spawned straight from there
    fails at exec with EACCES (which reads like a permission bug much later in the
    lane), so both binaries are published root-owned 0755 first.
    """
    return publish_one(monitor_bin), publish_one(engine_bin)


def prepare_lab(lane, monitor_bin, engine_bin, artifacts, port,
                static_dir=None, data_dir=None, password=PASSWORD,
                with_helper=True):
    """Prepare credentials/authority and start the formal service."""
    require_linux_root()
    ensure_service_user()
    monitor_bin, engine_bin = publish_binaries(monitor_bin, engine_bin)
    if static_dir is not None:
        static_dir = publish_static(static_dir)
    data_dir = Path(data_dir) if data_dir else MONITOR_DATA
    if with_helper:
        install_helper(engine_bin)
        write_proxy_config()
    write_credentials(data_dir, password=password)
    helper = None
    if with_helper:
        helper = start_helper(artifacts)
        lane.check('sbox-cm daemon socket authority', True)
    service = Service(monitor_bin, data_dir, port, user=SERVICE_USER,
                      static_dir=static_dir,
                      management_socket=SOCKET_PATH if with_helper else None,
                      artifacts=artifacts)
    service.start()
    service.wait_session()
    lane.check('formal service is listening on loopback', True)
    return service, helper


def stop_lab(lane, service, helper):
    try:
        code = service.stop()
        lane.add('service exits 0 on SIGTERM', code == 0,
                 'exit code %r' % (code,))
    finally:
        if helper is not None:
            helper.stop()
            lane.check('sbox-cm daemon stopped', True)


# ---------------------------------------------------------------------- modes --

def mode_api_parity(lane, args):
    oracle = extract_python_oracle(SERVER_PY)
    lane.check('oracle dispatch extraction succeeded', True)
    lane.check('oracle advertises GET, POST',
               oracle['constants']['SUPPORTED_METHODS'] == ALLOW_ALL,
               oracle['constants']['SUPPORTED_METHODS'])
    model = build_python_model(oracle)
    paths = candidate_paths(oracle, model)
    lane.check('parity probe inventory is non-empty', len(paths) > 30,
               len(paths))

    service = helper = None
    try:
        service, helper = prepare_lab(
            lane, args.monitor_bin, args.engine_bin, args.artifacts,
            args.port, static_dir=args.static_dir)
        anonymous = Client(args.port, log=[])
        auth = Client(args.port, log=[])
        login(auth, PASSWORD)
        with lane.stage('parity-surface'):
            surface_rows, head_deviations = compare_surface(
                lane, oracle, model, paths, anonymous, auth, [])
        with lane.stage('parity-error-text'):
            error_rows = error_text_checks(lane, oracle, auth)
        with lane.stage('real-operations'):
            results = real_operations(lane, auth, anonymous, args.port,
                                      args.artifacts, oracle)
        matrix = {
            'head': evidence_head(),
            'head_env': os.environ.get('G2B_HEAD', '').strip(),
            'oracle_source': str(SERVER_PY),
            'go_source': [str(DISPATCH_GO), str(ROUTES_GO)],
            'extracted_constants': {
                'STATIC_ROUTES': oracle['constants']['STATIC_ROUTES'],
                'MUTATION_ROUTES': oracle['constants']['MUTATION_ROUTES'],
                'P6_ROUTES': oracle['constants']['P6_ROUTES'],
                'SUPPORTED_METHODS': oracle['constants']['SUPPORTED_METHODS'],
                'remote_ingest_path': oracle['remote_ingest_path'],
            },
            'inventory_size': len(paths),
            'routes': surface_rows,
            'gate_checks': [row for row in lane.rows
                            if row['stage'] == 'parity-surface' and
                            ('gate' in row['check'] or
                             row['check'].startswith('no-session-gate'))],
            'errors': error_rows,
            'documented_deviations': head_deviations,
            'registered_deviations': {
                '%s %s' % key: value
                for key, value in REGISTERED_DEVIATIONS.items()},
            'checkpoint_reference': CHECKPOINT_REF,
        }
        (Path(args.artifacts) / 'api-parity-matrix.json').write_text(
            json.dumps(matrix, indent=2, sort_keys=True) + '\n',
            encoding='utf-8')
        (Path(args.artifacts) / 'real-operations.json').write_text(
            json.dumps(results, indent=2, sort_keys=True) + '\n',
            encoding='utf-8')
        (Path(args.artifacts) / 'http-requests.json').write_text(
            json.dumps(anonymous.log + auth.log, indent=2) + '\n',
            encoding='utf-8')
        lane.check('parity matrix saved', True)
    except Exception as exc:  # noqa: BLE001 - the report must survive
        lane.fail('api-parity lane aborted', traceback.format_exc()[-6000:])
        raise LaneError(str(exc))
    finally:
        if service is not None:
            try:
                stop_lab(lane, service, helper)
            except Exception:  # noqa: BLE001 - teardown never hides the result
                lane.fail('api-parity teardown', traceback.format_exc()[-3000:])


def _python_make_db(directory, version):
    result = run([sys.executable, str(HISTORY_MAKE_DB), 'make', str(directory),
                  str(version)], timeout=120)
    if result.returncode != 0:
        raise LaneError('make_db v%s failed: %s'
                        % (version, result.stderr.decode('utf-8',
                                                        'replace')[-2000:]))
    return json.loads(result.stdout.decode('utf-8'))


def _python_inspect_db(directory):
    result = run([sys.executable, str(HISTORY_MAKE_DB), 'inspect',
                  str(directory)], timeout=120)
    if result.returncode != 0:
        raise LaneError('inspect failed: %s'
                        % result.stderr.decode('utf-8', 'replace')[-2000:])
    return json.loads(result.stdout.decode('utf-8'))


def _sqlite_meta(directory):
    """Read the on-disk schema version WITHOUT opening the oracle runtime.

    Python's IncidentHistory MIGRATES a v1..v4 file when it opens, so asking the
    Python inspector would also hide a failed Go migration. This read-only probe
    records what the Go process actually left on disk.
    """
    import sqlite3
    path = Path(directory) / 'history.sqlite3'
    connection = sqlite3.connect('file:%s?mode=ro' % path, uri=True)
    try:
        row = connection.execute(
            "SELECT value FROM meta WHERE key = 'schema_version'").fetchone()
        tables = [name for (name,) in connection.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' "
            "ORDER BY name")]
    finally:
        connection.close()
    return {'schema_version': row[0] if row else None, 'tables': tables}


def mode_persistence(lane, args):
    require_linux_root()
    ensure_service_user()
    monitor_bin = publish_one(args.monitor_bin)
    artifacts = Path(args.artifacts)
    ladder_root = artifacts / 'ladder'
    ladder_root.mkdir(parents=True, exist_ok=True)
    lane.check('history migration ladder directory created', True)

    rows = []
    for version in (1, 2, 3, 4, 5):
        data_dir = Path(tempfile.mkdtemp(prefix='g2b-ladder-%d-' % version,
                                         dir='/tmp'))
        service = None
        try:
            diagnostics = data_dir / 'diagnostics'
            diagnostics.mkdir(mode=0o700)
            produced = _python_make_db(diagnostics, version)
            db = diagnostics / 'history.sqlite3'
            original = db.stat()
            lane.check('python builds schema v%d' % version,
                       produced.get('version') == version, produced)
            pwd, grp = service_ids()
            chown_tree(data_dir, pwd.pw_uid, grp.gr_gid)
            os.chmod(data_dir, 0o700)
            port = args.port + version
            service = Service(monitor_bin, data_dir, port,
                              user=SERVICE_USER, artifacts=artifacts)
            service.start()
            client = service.wait_session()
            status, _headers, payload, raw = client.json_request(
                'GET', '/api/v1/session')
            enabled = (payload or {}).get('history_enabled')
            lane.check('service opens python schema v%d (history enabled)'
                       % version, status == 200 and enabled is True,
                       'status=%s payload=%r' % (status, payload))
            code = service.stop()
            lane.check('service exits 0 after opening v%d' % version,
                       code == 0, 'exit=%r' % (code,))
            on_disk = _sqlite_meta(diagnostics)
            lane.check('Go migrated the v%d file to v5 on disk' % version,
                       on_disk.get('schema_version') == '5',
                       on_disk)
            inspection = _python_inspect_db(diagnostics)
            lane.check('same database throughout upgrade and rollback',
                       os.path.samestat(original, db.stat()) and
                       not (data_dir / 'history.sqlite3').exists(), str(db))
            lane.check('python re-adopts v%d database after Go migration'
                       % version,
                       inspection.get('schema_version') == '5' and
                       (inspection.get('health') or {}).get('degraded')
                       is False,
                       inspection)
            rows.append({'source_version': version,
                         'service_history_enabled': enabled,
                         'on_disk_after_go': on_disk,
                         'python_schema_version_after':
                             inspection.get('schema_version'),
                         'python_health': inspection.get('health')})
        finally:
            if service is not None:
                service.kill()
            shutil.rmtree(data_dir, ignore_errors=True)
    (artifacts / 'history-ladder.json').write_text(
        json.dumps(rows, indent=2, sort_keys=True) + '\n', encoding='utf-8')

    # Python -> Go service -> Python round trip for auth.json/access.json.
    data_dir = Path(tempfile.mkdtemp(prefix='g2b-auth-', dir='/tmp'))
    service = None
    try:
        write_credentials(data_dir, password=PASSWORD,
                          entries=('127.0.0.1',))
        auth_before = sha256_file(data_dir / 'auth.json')
        access_before = sha256_file(data_dir / 'access.json')
        port = args.port + 10
        service = Service(monitor_bin, data_dir, port, user=SERVICE_USER,
                          artifacts=artifacts)
        service.start()
        client = service.wait_session()
        login(client, PASSWORD)
        status, _headers, payload, raw = client.json_request(
            'POST', '/api/v1/password',
            {'current_password': PASSWORD, 'new_password': NEW_PASSWORD})
        lane.check('service writes the rotated auth.json', status == 200,
                   raw[:300])
        login(client, NEW_PASSWORD)
        status, _headers, payload, raw = client.json_request(
            'POST', '/api/v1/whitelist', {'entry': '198.51.100.0/24'})
        lane.check('service writes the mutated access.json', status == 200,
                   raw[:300])
        code = service.stop()
        lane.check('service exits 0 after the credential round trip',
                   code == 0, 'exit=%r' % (code,))

        from web.access import AccessPolicy
        from web.auth import AuthStore

        store = AuthStore(str(data_dir))
        lane.check('python verifies the Go-written password',
                   store.verify_password(NEW_PASSWORD) is True)
        lane.check('python refuses the superseded password',
                   store.verify_password(PASSWORD) is False)
        policy = AccessPolicy(str(data_dir))
        entries = list(policy.entries())
        lane.check('python reads the Go-written whitelist entry',
                   '198.51.100.0/24' in entries, entries)
        auth_after = sha256_file(data_dir / 'auth.json')
        access_after = sha256_file(data_dir / 'access.json')
        lane.check('auth.json was rewritten by the service',
                   auth_after != auth_before)
        lane.check('access.json was rewritten by the service',
                   access_after != access_before)
        (artifacts / 'auth-access-roundtrip.json').write_text(
            json.dumps({'auth_before': auth_before, 'auth_after': auth_after,
                        'access_before': access_before,
                        'access_after': access_after,
                        'whitelist_entries': entries}, indent=2) + '\n',
            encoding='utf-8')
    finally:
        if service is not None:
            service.kill()
        shutil.rmtree(data_dir, ignore_errors=True)


def mode_browser(lane, args):
    if not args.browser_script:
        raise LaneError('browser mode requires --browser-script')
    if not args.node_modules:
        raise LaneError('browser mode requires --node-modules')
    browser_script = Path(args.browser_script).resolve()
    if not browser_script.is_file():
        raise LaneError('browser script missing: %s' % browser_script)
    artifacts = Path(args.artifacts)
    download_dir = artifacts / 'downloads'
    download_dir.mkdir(parents=True, exist_ok=True)
    trace_path = artifacts / 'playwright-trace.zip'

    service = helper = None
    try:
        service, helper = prepare_lab(
            lane, args.monitor_bin, args.engine_bin, artifacts, args.port,
            static_dir=args.static_dir)
        auth = Client(args.port, log=[])
        login(auth, PASSWORD)
        status, _headers, payload, raw = auth.json_request(
            'POST', '/api/v1/management/activate', {})
        lane.check('browser lane activates the management plane',
                   status == 200, raw[:300])
        _poll_management(lane, auth, want_active=True)
        lane.check('browser lane management gate is fresh/active', True)

        report_path = artifacts / 'browser-node-report.json'
        environment = dict(os.environ)
        environment.update({
            'G2B_URL': 'http://127.0.0.1:%d' % args.port,
            'G2B_PASSWORD': PASSWORD,
            'G2B_ARTIFACTS': str(artifacts),
            'G2B_DOWNLOAD_DIR': str(download_dir),
            'G2B_TRACE_PATH': str(trace_path),
            'NODE_PATH': str(Path(args.node_modules).resolve()),
        })
        # `node` is resolved through NODE_BIN when the lane is launched through
        # sudo: sudo's secure_path does not necessarily contain the toolcache
        # node, and a browser lane that silently used the wrong runtime would be
        # harder to diagnose than an explicit path.
        node_bin = os.environ.get('NODE_BIN') or 'node'
        result = run([node_bin, str(browser_script)], env=environment,
                     timeout=args.browser_timeout, cwd=str(ROOT))
        (artifacts / 'browser-node.log').write_text(
            result.stdout.decode('utf-8', 'replace') +
            '\n--- stderr ---\n' +
            result.stderr.decode('utf-8', 'replace'), encoding='utf-8')
        lane.check('playwright browser check exits 0',
                   result.returncode == 0,
                   result.stderr.decode('utf-8', 'replace')[-4000:])
        report = {}
        if report_path.is_file():
            report = json.loads(report_path.read_text(encoding='utf-8'))
        lane.check('browser node report exists', bool(report))
        # The existing shell carries one inline style attribute while the service
        # sends `Content-Security-Policy: default-src 'self'`; Chromium reports
        # that pre-existing violation as a console error. UI changes are out of
        # scope for this lane, so only UNEXPECTED console errors fail it and the
        # known finding is recorded in the report and matrix.
        lane.check('zero unexpected browser console errors',
                   report.get('console_errors') == [],
                   report.get('console_errors'))
        lane.check('zero uncaught page errors',
                   report.get('page_errors') == [], report.get('page_errors'))
        known = report.get('known_console_findings') or []
        # Exactly ONE registered finding, with the exact CSP sentence. The shell
        # ships one inline style attribute that the reviewed CSP blocks; UI is out
        # of scope for this round. A second/different finding is an unexpected
        # console error, and ZERO findings means the registered defect changed
        # (or the CSP regressed differently) -- both fail, so the classification
        # can never hide a new browser error.
        lane.check('exactly one registered CSP inline-style finding (the '
                   'unmodified shell\'s known inline style)',
                   len(known) == 1 and
                   'inline style' in
                   ((known[0] or {}).get('text') or '').lower() and
                   'content security policy' in
                   ((known[0] or {}).get('text') or '').lower(),
                   known)
        (artifacts / 'known-console-findings.json').write_text(
            json.dumps(known, indent=2) + '\n', encoding='utf-8')
        lane.check('login overlay dismissed after the UI login',
                   (report.get('login') or {}).get('overlay_hidden') is True,
                   report.get('login'))
        lane.check('dashboard shell rendered',
                   (report.get('dashboard') or {}).get('app_visible') is True,
                   report.get('dashboard'))
        lane.check('dashboard view title is the overview title',
                   (report.get('dashboard') or {}).get('view_title') == '概览',
                   report.get('dashboard'))
        lane.check('download completed through the UI',
                   (report.get('download') or {}).get('saved') is True,
                   report.get('download'))
        lane.check('downloaded export file is non-empty YAML',
                   (report.get('download') or {}).get('bytes', 0) > 0 and
                   (report.get('download') or {}).get('has_yaml') is True,
                   report.get('download'))
        urls = report.get('request_urls') or []
        for needle in ('/api/v1/login', '/api/v1/snapshot',
                       '/api/v1/clients/export'):
            lane.check('browser request log contains %s' % needle,
                       any(needle in url for url in urls),
                       urls[-40:])
        lane.check('browser recorded a non-trivial request log',
                   len(urls) >= 10, len(urls))
        lane.check('playwright trace was captured', trace_path.is_file(),
                   'missing %s' % trace_path)
        (artifacts / 'browser-requests.json').write_text(
            json.dumps(report.get('requests') or [], indent=2) + '\n',
            encoding='utf-8')
    finally:
        if service is not None:
            try:
                stop_lab(lane, service, helper)
            except Exception:  # noqa: BLE001
                lane.fail('browser teardown', traceback.format_exc()[-3000:])


def mode_self_test(lane, args):
    """Validate the extraction half of the driver without a Linux service.

    This mode exists so the parity inventory can be reviewed on any host; the
    workflow never calls it.
    """
    oracle = extract_python_oracle(SERVER_PY)
    model = build_python_model(oracle)
    paths = candidate_paths(oracle, model)
    summary = {
        'static_routes': oracle['constants']['STATIC_ROUTES'],
        'mutation_routes': oracle['constants']['MUTATION_ROUTES'],
        'p6_routes': oracle['constants']['P6_ROUTES'],
        'supported_methods': oracle['constants']['SUPPORTED_METHODS'],
        'remote_ingest_path': oracle['remote_ingest_path'],
        'get_routes': len(model['get']),
        'post_routes': len(model['post']),
        'get_prefixes': model['get_prefixes'],
        'post_prefixes': model['post_prefixes'],
        'candidate_paths': len(paths),
        'go_literal_candidates': sorted(go_path_candidates()),
        'sample_expectations': {},
    }
    for method, path in (('post', '/api/v1/login'),
                         ('post', '/api/v1/clients/add'),
                         ('post', '/api/v1/clients/delete'),
                         ('post', '/api/v1/clients/probes/list'),
                         ('post', '/api/v1/clients/probes/enroll'),
                         ('get', '/api/v1/clients/export'),
                         ('post', '/api/v1/clients/export'),
                         ('get', '/api/v1/incidents/rearm'),
                         ('get', '/api/v1/incidents/1/host-evidence'),
                         ('post', '/api/v1/incidents/rearm'),
                         ('get', '/api/v1/markers'),
                         ('post', '/api/v1/markers'),
                         ('post', '/api/v1/remote-probes/ingest'),
                         ('get', '/recovery'),
                         ('post', '/api/v1/recovery'),
                         ('get', '/')):
        summary['sample_expectations']['%s %s' % (method.upper(), path)] = \
            expected_route(model, method, path)
    print(json.dumps(summary, indent=2, sort_keys=True, ensure_ascii=False))

    expected = summary['sample_expectations']
    checks = [
        ('login is a dispatch', expected['POST /api/v1/login'] is not None and
         expected['POST /api/v1/login']['kind'] == 'dispatch'),
        ('client.add is session+CSRF, NOT step-up',
         expected['POST /api/v1/clients/add'] is not None and
         expected['POST /api/v1/clients/add']['csrf'] is True and
         expected['POST /api/v1/clients/add']['stepup'] is False),
        ('client.delete is step-up',
         expected['POST /api/v1/clients/delete']['stepup'] is True),
        ('probe.list is session+CSRF, NOT step-up',
         expected['POST /api/v1/clients/probes/list']['stepup'] is False),
        ('probe.enroll is step-up',
         expected['POST /api/v1/clients/probes/enroll']['stepup'] is True),
        ('export is POST-only (GET is the method error)',
         expected['GET /api/v1/clients/export']['kind'] == 'method_error' and
         expected['GET /api/v1/clients/export']['allow'] == 'POST'),
        ('export POST is step-up',
         expected['POST /api/v1/clients/export']['stepup'] is True),
        ('incidents/rearm GET is the method error',
         expected['GET /api/v1/incidents/rearm']['kind'] == 'method_error' and
         expected['GET /api/v1/incidents/rearm']['allow'] == 'POST'),
        ('incidents/rearm POST is step-up',
         expected['POST /api/v1/incidents/rearm']['stepup'] is True),
        ('incident host-evidence is a session read',
         expected['GET /api/v1/incidents/1/host-evidence']['session'] is True),
        ('markers POST is step-up',
         expected['POST /api/v1/markers']['stepup'] is True),
        ('ingest is dispatched (DARK is runtime state, not routing)',
         expected['POST /api/v1/remote-probes/ingest']['kind'] == 'dispatch'),
        ('the recovery shell is a static dispatch',
         expected['GET /recovery']['kind'] == 'dispatch'),
        ('recovery POST is a dispatch',
         expected['POST /api/v1/recovery']['kind'] == 'dispatch'),
        ('static root is a dispatch',
         expected['GET /']['kind'] == 'dispatch'),
    ]
    for name, ok in checks:
        lane.check('self-test: ' + name, ok)
    lane.check('self-test: inventory covers the mounted families', len(paths) > 40,
               len(paths))


# ------------------------------------------------------------------------ main --

def build_parser():
    parser = argparse.ArgumentParser(
        description='UM-G2-B formal-service API/browser qualification lab')
    sub = parser.add_subparsers(dest='mode', required=True)

    def common(subparser):
        subparser.add_argument('--monitor-bin', default='')
        subparser.add_argument('--engine-bin', default='')
        subparser.add_argument('--artifacts',
                               default=os.environ.get('RUNNER_TEMP',
                                                      '/tmp') + '/g2b-lab')
        subparser.add_argument('--port', type=int, default=DEFAULT_PORT)
        subparser.add_argument('--static-dir',
                               default=str(ROOT / 'monitor-v2/web/static'))
        subparser.add_argument('--browser-script', default='')
        subparser.add_argument('--node-modules', default='')
        subparser.add_argument('--browser-timeout', type=int, default=240)

    parity = sub.add_parser('api-parity')
    common(parity)
    persistence = sub.add_parser('persistence')
    common(persistence)
    browser = sub.add_parser('browser')
    common(browser)
    self_test = sub.add_parser('self-test')
    common(self_test)
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    expected_head = os.environ.get('G2B_HEAD', '').strip()
    actual_head = git_head()
    if expected_head and actual_head and expected_head != actual_head:
        print('EVIDENCE HEAD MISMATCH: dispatched %s but checkout is %s; the '
              'lane would label the wrong tree' % (expected_head, actual_head))
        return 3
    lane = Lane(args.mode, args.artifacts)
    try:
        if args.mode == 'api-parity':
            if not Path(args.monitor_bin).is_file():
                raise LaneError('missing --monitor-bin: %s' % args.monitor_bin)
            if not Path(args.engine_bin).is_file():
                raise LaneError('missing --engine-bin: %s' % args.engine_bin)
            mode_api_parity(lane, args)
        elif args.mode == 'persistence':
            if not Path(args.monitor_bin).is_file():
                raise LaneError('missing --monitor-bin: %s' % args.monitor_bin)
            mode_persistence(lane, args)
        elif args.mode == 'browser':
            if not Path(args.monitor_bin).is_file():
                raise LaneError('missing --monitor-bin: %s' % args.monitor_bin)
            if not Path(args.engine_bin).is_file():
                raise LaneError('missing --engine-bin: %s' % args.engine_bin)
            mode_browser(lane, args)
        else:
            mode_self_test(lane, args)
    except LaneError as exc:
        lane.fail('lane error', str(exc))
        print('LANE ERROR: %s' % exc, file=sys.stderr)
    except Exception:  # noqa: BLE001 - a crash is a report, never a silent exit
        lane.fail('unexpected crash', traceback.format_exc()[-6000:])
        traceback.print_exc()
    finally:
        path = lane.save()
        print('report: %s (%s, %d checks, %s)'
              % (path, lane.mode, len(lane.rows),
                 'PASS' if lane.ok() else 'FAIL'))
    return 0 if lane.ok() else 1


if __name__ == '__main__':
    sys.exit(main())
