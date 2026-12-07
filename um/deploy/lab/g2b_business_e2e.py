#!/usr/bin/env python3
"""UM-G2-B Checkpoint A: formal-service P6 and Remote-Probe business closure.

This lane proves the EIGHT P6 delivery routes and the machine ingest plane on the
FORMAL Go service (``cmd/um-monitor-service``), against the material the product
actually reads on a Linux host:

    root-owned generic Agent artifact      /usr/local/share/sbox-p6-artifact
    immutable Windows release              /usr/local/share/sbox-p6-windows/<sha>/
    per-device quality recipient           /var/lib/singbox-quality-distribution
    frozen remote-probe registry           /etc/singbox-monitor/remote-probes.json
    the REAL sbox-cm daemon + worker       /usr/local/lib/sbox-cm/{sbox-cm,sbox-cm-ops}
    a non-root Monitor runtime             user/group sboxweb

Nothing here substitutes a fake helper for a SUCCESS path. The only synthetic
material is the CONTENT of the Windows software archive and the quality software
bytes: Authenticode signing is a publisher/release gate that Linux never verifies
(see ``monitor-v2/p6_distribution.py`` module docstring and
``tests/remote-production/test_distribution.py``). The publication ADMISSION,
content-addressing, digests, scopes, DAC checks, recipient binding and ZIP
assembly are the real code paths.

Two negative controls that cannot be produced against the real daemon
deterministically (single delivery slot contention, and a post-dispatch
transport loss) run against a small e3-rpc/1 stub in a SEPARATE service
instance. They are labelled ``stub`` in the report and never stand in for a
success path.

Usage (Linux, root; the workflow builds the two binaries first)::

    sudo python3 um/deploy/lab/g2b_business_e2e.py \\
        --monitor-bin "$RUNNER_TEMP/um-monitor-service" \\
        --engine-bin  "$RUNNER_TEMP/um-config-txn" \\
        --artifacts   "$RUNNER_TEMP/g2b-business"

Exit status is 0 only when every stage is PASS. A SKIP is a failure here: the
lane exists to prevent "green because nothing ran".
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import importlib.util
import io
import json
import os
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import zipfile
from contextlib import contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path[:0] = [
    str(ROOT / 'monitor-v2'),
    str(ROOT / 'tests/remote-production'),
    str(ROOT / 'tools'),
]

# --------------------------------------------------------------------- constants

SERVICE_USER = 'sboxweb'
SERVICE_GROUP = 'sboxweb'

ARTIFACT_DIR = Path('/usr/local/share/sbox-p6-artifact')
DIST_ROOT = Path('/usr/local/share/sbox-p6-windows')
QUALITY_ROOT = Path('/var/lib/singbox-quality-distribution')
QUALITY_RECEIVER = Path('/var/lib/singbox-quality-receiver')
HELPER_DIR = Path('/usr/local/lib/sbox-cm')
STATE_DIR = Path('/var/lib/sbox-cm')
MONITOR_CONFIG = Path('/etc/singbox-monitor')
MONITOR_DATA = Path('/var/lib/singbox-monitor')
PROXY_ROOT = Path('/root/sbox')
SOCKET_PATH = Path('/run/sbox-cm/sbox-cm.sock')

PUBLIC_IP = '192.0.2.10'          # TEST-NET-1: no traffic leaves the box
PUBLIC_PORT = 38443
MONITOR_PORT = 9191               # p6_provision.live_proof() is fixed to 9191
PASSWORD = 'g2b-business-qualification-2026'
CLIENT_NAME = 'event-pc'
DEVICE_ONE = 'laptop-01'
DEVICE_TWO = 'laptop-02'


class StageError(Exception):
    pass


def sha256(raw):
    return hashlib.sha256(raw).hexdigest()


def run(cmd, *, user=None, group=None, groups=None, env=None, cwd=None,
        timeout=120, check=False, input_bytes=None):
    result = subprocess.run(
        cmd, user=user, group=group, extra_groups=groups, env=env, cwd=cwd,
        timeout=timeout, input=input_bytes, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE)
    if check and result.returncode != 0:
        raise StageError('command failed (%d): %s\n%s' % (
            result.returncode, ' '.join(str(x) for x in cmd),
            result.stderr.decode('utf-8', 'replace')[-4000:]))
    return result


def monitor_run(cmd, **kwargs):
    """Run one probe as the production monitor identity (uid AND gid sboxweb)."""
    return run(cmd, user=SERVICE_USER, group=SERVICE_GROUP, groups=[],
               **kwargs)


def write_owned(path, raw, mode=0o600, uid=0, gid=0):
    if isinstance(raw, str):
        raw = raw.encode()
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


def sboxweb_ids():
    import grp
    import pwd
    try:
        return pwd.getpwnam(SERVICE_USER), grp.getgrnam(SERVICE_GROUP)
    except KeyError as exc:
        raise StageError('user/group %s missing: %s' % (SERVICE_USER, exc))


# ---------------------------------------------------------------------- report

class Qualification:
    def __init__(self, artifacts_dir):
        self.artifacts = artifacts_dir
        self.results = []
        self._current = None

    def check(self, condition, message):
        if self._current is not None:
            self._current['checks'] += 1
        if not condition:
            raise StageError(message)

    @contextmanager
    def stage(self, name):
        record = {'name': name, 'status': 'PASS', 'checks': 0, 'detail': []}
        self.results.append(record)
        self._current = record
        started = time.time()
        try:
            yield record
        except StageError as exc:
            record['status'] = 'FAIL'
            record['detail'].append(str(exc))
        except Exception:                       # noqa: BLE001 - report, never abort the lane
            record['status'] = 'FAIL'
            record['detail'].append(traceback.format_exc()[-6000:])
        finally:
            record['seconds'] = round(time.time() - started, 3)
            self._current = None
            print('[stage] %-46s %s %6.2fs%s' % (
                name, record['status'], record['seconds'],
                '' if record['status'] == 'PASS' else ' :: ' +
                ' | '.join(record['detail'])[-1500:]),
                flush=True)

    def ok(self):
        return all(record['status'] == 'PASS' for record in self.results)


# ------------------------------------------------------------------- evidence

def save_artifact(name, raw):
    path = ARTIFACTS / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(raw)
    return path


# ------------------------------------------------------------------ HTTP client

class Session:
    """The browser spine: session cookie + CSRF header, real http.client."""

    def __init__(self, port=MONITOR_PORT, scheme='http'):
        self.port = port
        self.scheme = scheme
        self.cookie = None
        self.csrf = None

    def request(self, method, path, body=None, *, cookie=True, csrf=True,
                headers=None, timeout=45):
        connection_cls = (http.client.HTTPSConnection if self.scheme == 'https'
                          else http.client.HTTPConnection)
        context = None
        if self.scheme == 'https':
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        connection = connection_cls('127.0.0.1', self.port, timeout=timeout,
                                    context=context) if context else \
            connection_cls('127.0.0.1', self.port, timeout=timeout)
        sending = {'Content-Type': 'application/json'}
        if headers:
            sending.update(headers)
        if cookie and self.cookie:
            sending['Cookie'] = 'monitor_session=' + self.cookie
        if csrf and method == 'POST' and self.csrf:
            sending['X-CSRF-Token'] = self.csrf
        raw = None
        if body is not None:
            raw = body if isinstance(body, bytes) else json.dumps(body).encode()
        try:
            connection.request(method, path, raw, sending)
            response = connection.getresponse()
            return response.status, dict((k.lower(), v) for k, v in
                                         response.getheaders()), response.read()
        finally:
            connection.close()

    def json_request(self, method, path, body=None, **kwargs):
        status, headers, raw = self.request(method, path, body, **kwargs)
        try:
            payload = json.loads(raw) if raw else None
        except ValueError:
            payload = None
        return status, headers, payload, raw

    def login(self):
        status, headers, payload, raw = self.json_request(
            'POST', '/api/v1/login', {'password': PASSWORD})
        if status != 200:
            raise StageError('login=%s body=%r' % (status, raw[:400]))
        for value in headers.get('set-cookie', '').split(','):
            for part in value.split(';'):
                part = part.strip()
                if part.startswith('monitor_session='):
                    self.cookie = part.split('=', 1)[1]
        if not self.cookie:
            raise StageError('login answered no monitor_session cookie')
        status, _, payload, _ = self.json_request('GET', '/api/v1/session')
        if status != 200:
            raise StageError('session=%s after login' % status)
        self.csrf = (payload or {}).get('csrf_token')
        if not self.csrf:
            raise StageError('session document carries no csrf_token')
        return payload


# --------------------------------------------------------------- process helpers

class Process:
    def __init__(self, label, cmd, *, user=None, log_path=None, env=None):
        self.label = label
        self.log_path = Path(log_path) if log_path else None
        log = (open(log_path, 'wb', buffering=0) if log_path
               else subprocess.DEVNULL)
        self._log = log
        self.proc = subprocess.Popen(
            [str(x) for x in cmd], user=user,
            group=(SERVICE_GROUP if user else None),
            extra_groups=([] if user else None), env=env,
            stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
            start_new_session=True)

    def alive(self):
        return self.proc is not None and self.proc.poll() is None

    def exit_code(self):
        return None if self.proc is None else self.proc.poll()

    def log_tail(self, limit=6000):
        if self.log_path is None or not self.log_path.exists():
            return ''
        try:
            raw = self.log_path.read_bytes()
        except OSError:
            return ''
        return raw[-limit:].decode('utf-8', 'replace')

    def stop(self, timeout=20):
        if self.proc is None or self.proc.poll() is not None:
            return self.proc.returncode if self.proc else None
        self.proc.send_signal(signal.SIGTERM)
        try:
            return self.proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            return self.proc.wait(timeout=10)

    def close(self):
        if self._log not in (None, subprocess.DEVNULL):
            try:
                self._log.close()
            except OSError:
                pass


def wait_until(predicate, timeout, description):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            value = predicate()
            if value:
                return value
        except Exception as exc:                # noqa: BLE001 - retried probe
            last = exc
        time.sleep(0.1)
    raise StageError('timed out waiting for %s%s' % (
        description, '' if last is None else ' (%r)' % (last,)))


# ------------------------------------------------------------------- authority

ORACLE_ROOT = Path('/usr/local/libexec/g2b-business/monitor-v2')


def install_oracle_copy():
    """Copy the Python oracle modules where the monitor identity can read them.

    The checkout lives under the runner's private home, which sboxweb cannot
    traverse. The oracle-side store/registry verifications must run as the same
    identity that owns the SQLite files, so the modules are published read-only at
    a root-owned 0755 path.
    """
    if ORACLE_ROOT.exists():
        shutil.rmtree(ORACLE_ROOT)
    shutil.copytree(ROOT / 'monitor-v2', ORACLE_ROOT)
    for path in [ORACLE_ROOT, *ORACLE_ROOT.rglob('*')]:
        meta = os.lstat(path)
        if stat.S_ISDIR(meta.st_mode):
            os.chmod(path, 0o755)
            os.chown(path, 0, 0)
        elif stat.S_ISREG(meta.st_mode):
            os.chmod(path, 0o644)
            os.chown(path, 0, 0)


def install_helper(engine_bin):
    """Install the REAL sbox-cm daemon/worker at the product's fixed paths."""
    HELPER_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(HELPER_DIR, 0o755)
    for name, mode in (('sbox-cm', 0o755), ('sbox-cm-ops', 0o755),
                       ('p6_provision.py', 0o644), ('p6_bundle.py', 0o644),
                       ('p6_artifact.py', 0o644), ('p6_distribution.py', 0o644),
                       ('publish-p6-windows.py', 0o644)):
        source = ROOT / 'sbox-cm' / name
        if not source.exists():
            source = ROOT / 'monitor-v2' / name
        if not source.exists():
            source = ROOT / 'tools' / name
        if not source.exists():
            raise StageError('helper source missing: %s' % name)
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

    STATE_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(STATE_DIR, 0o700)
    os.chown(STATE_DIR, 0, 0)
    PROXY_ROOT.mkdir(parents=True, exist_ok=True)
    os.chmod(PROXY_ROOT, 0o700)
    os.chown(PROXY_ROOT, 0, 0)


def build_and_install_artifact():
    spec = importlib.util.spec_from_file_location(
        'g2b_build_artifact', ROOT / 'tools/build-p6-artifact.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    manifest, agent = module.build()
    ARTIFACT_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(ARTIFACT_DIR, 0o755)
    write_owned(ARTIFACT_DIR / 'artifact.json',
                json.dumps(manifest, sort_keys=True).encode('ascii') + b'\n',
                0o644)
    write_owned(ARTIFACT_DIR / 'p6-agent.pyz', agent, 0o644)
    return manifest, agent


def read_artifact_installed():
    from p6_artifact import read_artifact
    return read_artifact(str(ARTIFACT_DIR))


def write_monitor_credentials():
    from web.access import AccessPolicy
    from web.auth import AuthStore
    MONITOR_DATA.mkdir(parents=True, exist_ok=True)
    os.chmod(MONITOR_DATA, 0o700)
    AuthStore(str(MONITOR_DATA)).set_password(PASSWORD)
    AccessPolicy(str(MONITOR_DATA)).add('127.0.0.1')
    pwd, grp = sboxweb_ids()
    os.chown(MONITOR_DATA, pwd.pw_uid, grp.gr_gid)
    os.chmod(MONITOR_DATA, 0o700)
    for name in ('auth.json', 'access.json'):
        path = MONITOR_DATA / name
        if path.exists():
            os.chown(path, pwd.pw_uid, grp.gr_gid)
            os.chmod(path, 0o600)


def write_binding():
    """Real TLS identity + P6 binding, exactly as sbox-cm publishes them."""
    from test_foundations import Certificates
    pwd, grp = sboxweb_ids()
    cert_root = Path(tempfile.mkdtemp(prefix='g2b-certs-', dir='/run'))
    certificates = Certificates(str(cert_root))
    certificates.new('vps', san='IP:' + PUBLIC_IP)
    MONITOR_CONFIG.mkdir(parents=True, exist_ok=True)
    os.chmod(MONITOR_CONFIG, 0o750)
    os.chown(MONITOR_CONFIG, 0, grp.gr_gid)
    binding = {
        'v': 1,
        'server_id': 'a' * 32,
        'ingest_url': 'https://%s:%d/api/v1/remote-probes/ingest' % (
            PUBLIC_IP, PUBLIC_PORT),
        'certificate_sha256': certificates.pin('vps'),
    }
    write_owned(MONITOR_CONFIG / 'p6-server.json',
                json.dumps(binding, sort_keys=True, separators=(',', ':')) + '\n',
                0o600)
    write_owned(MONITOR_CONFIG / 'p6-server.pem',
                certificates.pem('vps').encode('ascii') + b'\n', 0o640, 0,
                grp.gr_gid)
    return binding, certificates


def write_proxy_config():
    """A complete, valid proxy config carrying the P6 client, plus its state file.

    This is the same shape tests/remote-production/test_bundle_linux.py drives
    the real worker with; the credentials are lab-only and no sing-box runs.
    """
    config = {
        'inbounds': [
            {
                'type': 'vless', 'tag': 'vless-in', 'listen_port': 443,
                'users': [
                    {'name': 'legacy', 'uuid': 'legacy-uuid',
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
                    {'name': 'legacy', 'password': 'legacy-pass'},
                    {'name': CLIENT_NAME, 'password': 'g2b-hy2-lab-pass'},
                ],
            },
        ],
    }
    write_owned(PROXY_ROOT / 'sbconfig_server.json',
                json.dumps(config, sort_keys=True).encode(), 0o600)
    state = (
        "SERVER_IP='%s'\n"
        "PUBLIC_KEY='G2BQUALIFICATIONPUBLICKEY0000000000000000000000'\n"
        "HY_SERVER_NAME='www.example.com'\n"
        "HY_HOPPING=FALSE\n" % PUBLIC_IP)
    write_owned(PROXY_ROOT / 'config', state.encode(), 0o600)
    (PROXY_ROOT / 'clients').mkdir(parents=True, exist_ok=True)
    os.chmod(PROXY_ROOT / 'clients', 0o700)
    return config


# ------------------------------------------------------------------ publication

def publish_windows_release(manifest, agent):
    from p6_distribution import canonical, publish
    from test_distribution import fixture
    release, archive = fixture(agent=agent)
    if release['artifact'] != manifest:
        raise StageError('distribution artifact %r != installed %r' % (
            release['artifact'], manifest))
    staging = Path('/root/g2b-windows-stage')
    if staging.exists():
        shutil.rmtree(staging)
    staging.mkdir(mode=0o700)
    package = staging / 'windows-installer.zip'
    manifest_path = staging / 'release.json'
    package.write_bytes(archive)
    package.chmod(0o644)
    manifest_path.write_bytes(canonical(release))
    manifest_path.chmod(0o644)
    result = publish(
        package=str(package), manifest_path=str(manifest_path),
        expected_digest=sha256(manifest_path.read_bytes()),
        publisher=release['publisher'], scope=release['scope'],
        artifact=release['artifact'], root=str(DIST_ROOT))
    current = json.loads((DIST_ROOT / 'current.json').read_bytes())
    if current['archive_sha256'] != result['archive_sha256']:
        raise StageError('current.json pointer does not match publication')
    release_dir = DIST_ROOT / current['archive_sha256']
    if sorted(p.name for p in release_dir.iterdir()) != [
            'release.json', 'windows-installer.zip']:
        raise StageError('immutable release directory is not exactly two files')
    return release, archive, current


def publish_quality_release(agent_dir):
    from quality_failover import persistent
    from web import quality_distribution as distribution
    spec = importlib.util.spec_from_file_location(
        'g2b_quality_publish', ROOT / 'tools/publish-quality-windows.py')
    publisher = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(publisher)
    source = Path('/root/g2b-quality-source')
    if source.exists():
        shutil.rmtree(source)
    source.mkdir(mode=0o755)
    software = (b'G2B quality software fixture; NOT an Authenticode claim.\n'
                * 512)
    notices = b'synthetic third-party notices for the qualification lane\n'
    meta = {
        'v': 1,
        'publisher': distribution.PUBLISHER,
        'software': publisher.record(software),
        'notices': publisher.record(notices),
    }
    for name, raw in (('quality.exe', software), ('notices.txt', notices),
                      ('software.json', publisher.canonical(meta))):
        path = source / name
        path.write_bytes(raw)
        path.chmod(0o644)
    with socket.socket() as probe:
        probe.bind(('127.0.0.1', 0))
        port = probe.getsockname()[1]
    # The publisher writes into an existing root-owned publication root; the
    # reader's authority walk starts at the release directory and requires every
    # ancestor to be a root-owned directory without group/other write.
    QUALITY_ROOT.mkdir(parents=True, exist_ok=True)
    os.chmod(QUALITY_ROOT, 0o755)
    os.chown(QUALITY_ROOT, 0, 0)
    QUALITY_RECEIVER.parent.mkdir(parents=True, exist_ok=True)
    if QUALITY_RECEIVER.exists():
        shutil.rmtree(QUALITY_RECEIVER)
    persistent.init(QUALITY_RECEIVER, '127.0.0.1', port)
    receiver = {'server': None, 'thread': None}

    def restart():
        if receiver['server'] is not None:
            receiver['server'].shutdown()
            receiver['server'].server_close()
            receiver['thread'].join(3)
        value = persistent.config(QUALITY_RECEIVER)
        context = persistent.validate_leaf(
            QUALITY_RECEIVER, QUALITY_RECEIVER / 'server-cert.pem')
        from quality_failover.receiver import Server
        receiver['server'] = Server(
            ('127.0.0.1', value['port']), value['token'], context,
            value['minute_bytes'], accounts=value.get('accounts'))
        receiver['thread'] = threading.Thread(
            target=receiver['server'].serve_forever, daemon=True)
        receiver['thread'].start()

    published = publisher.publish(
        str(source), [{'name': CLIENT_NAME, 'device': DEVICE_ONE}],
        root=str(QUALITY_ROOT), state=str(QUALITY_RECEIVER), restart=restart)
    return publisher, published, software, notices, receiver


# ---------------------------------------------------------------- stub e3 server

def frame(payload):
    raw = json.dumps(payload, separators=(',', ':')).encode()
    return len(raw).to_bytes(4, 'big') + raw


class StubE3:
    """A controlled e3-rpc/1 peer for the two non-deterministic negative controls."""

    def __init__(self, path):
        self.path = Path(path)
        if self.path.exists():
            self.path.unlink()
        self.server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.server.bind(str(self.path))
        os.chmod(self.path, 0o660)
        pwd, grp = sboxweb_ids()
        os.chown(self.path, 0, grp.gr_gid)
        self.server.listen(16)
        self.closed = False
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()
        self.delay_bundle = 0.0
        self.lose_response_for = set()

    def _serve(self):
        while not self.closed:
            try:
                connection, _ = self.server.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(connection,),
                             daemon=True).start()

    def _handle(self, connection):
        try:
            length = int.from_bytes(self._recv_exact(connection, 4), 'big')
            request = json.loads(self._recv_exact(connection, length))
            op = request.get('op')
            request_id = request.get('request_id')
            if op == 'management.status':
                data = {
                    'management_active': True,
                    'helper': {'degraded': False, 'reconcile': 'clean'},
                    'lock': {'acquirable': True},
                }
                connection.sendall(frame({
                    'ok': True, 'v': 'e3-rpc/1', 'request_id': request_id,
                    'op': op, 'warnings': [], 'data': data}))
                return
            if op in self.lose_response_for:
                # The frame was received; answer nothing. The client sees a
                # read-stage transport failure, which the product must report
                # as result_unknown, never as a clean refusal.
                connection.close()
                return
            if op == 'client.bundle' and self.delay_bundle:
                time.sleep(self.delay_bundle)
                connection.sendall(frame({
                    'ok': True, 'v': 'e3-rpc/1', 'request_id': request_id,
                    'op': op, 'warnings': [], 'data': {}}))
                return
            connection.sendall(frame({
                'ok': False, 'v': 'e3-rpc/1', 'request_id': request_id,
                'error': {'code': 'E_P6_UNAVAILABLE', 'stage': 'stub',
                          'retriable': True, 'detail': 'stub', 'backup': None}}))
        except (OSError, ValueError):
            pass
        finally:
            try:
                connection.close()
            except OSError:
                pass

    @staticmethod
    def _recv_exact(connection, count):
        chunks = []
        remaining = count
        while remaining:
            chunk = connection.recv(remaining)
            if not chunk:
                raise OSError('peer closed')
            chunks.append(chunk)
            remaining -= len(chunk)
        return b''.join(chunks)

    def close(self):
        self.closed = True
        try:
            self.server.close()
        except OSError:
            pass


# --------------------------------------------------------------------- the lane

class Lane:
    def __init__(self, monitor_bin, engine_bin, artifacts):
        self.monitor_bin = Path(monitor_bin)
        self.engine_bin = Path(engine_bin)
        self.artifacts = Path(artifacts)
        self.qualification = Qualification(self.artifacts)
        self.daemon = None
        self.service = None
        self.stub_service = None
        self.stub = None
        self.receiver = None
        self.release = None
        self.manifest = None
        self.agent = None
        self.kept_processes = []

    # -- lifecycle ---------------------------------------------------------

    def preflight(self):
        with self.qualification.stage('preflight') as record:
            qualification = self.qualification
            qualification.check(sys.platform == 'linux',
                                'this lane runs on Linux only')
            qualification.check(os.geteuid() == 0, 'root is required for authority setup')
            for binary in (self.monitor_bin, self.engine_bin):
                qualification.check(binary.is_file(),
                                    'missing binary: %s' % binary)
            for command in ('jq', 'openssl', 'python3', 'curl'):
                qualification.check(shutil.which(command) is not None,
                                    'missing command: %s' % command)
            sboxweb_ids()
            record['checks'] += 1

    def prepare(self):
        with self.qualification.stage('prepare-authorities') as _record:
            q = self.qualification
            # $RUNNER_TEMP lives under the runner's private home, which the
            # unprivileged Monitor runtime cannot traverse. Install the binary at
            # a root-owned 0755 path before anything is spawned as sboxweb.
            runtime = Path('/usr/local/libexec/g2b-business')
            runtime.mkdir(parents=True, exist_ok=True)
            os.chmod(runtime, 0o755)
            os.chown(runtime, 0, 0)
            for source in (self.monitor_bin, self.engine_bin):
                target = runtime / source.name
                shutil.copyfile(source, target)
                os.chown(target, 0, 0)
                os.chmod(target, 0o755)
            self.monitor_bin = runtime / self.monitor_bin.name
            self.engine_bin = runtime / self.engine_bin.name
            install_oracle_copy()
            install_helper(self.engine_bin)
            self.manifest, self.agent = build_and_install_artifact()
            installed, installed_agent = read_artifact_installed()
            q.check(installed == self.manifest,
                    'installed artifact manifest mismatch')
            q.check(installed_agent == self.agent,
                    'installed artifact bytes mismatch')
            pwd, grp = sboxweb_ids()
            write_monitor_credentials()
            binding, certificates = write_binding()
            self.binding = binding
            self.certificates = certificates
            write_proxy_config()
            save_artifact('artifact-manifest.json',
                          json.dumps(self.manifest, sort_keys=True).encode())

    def start_privileged(self):
        with self.qualification.stage('start-privileged') as _record:
            q = self.qualification
            self.daemon = Process(
                'sbox-cm', [sys.executable, '-I', HELPER_DIR / 'sbox-cm', 'run'],
                log_path=self.artifacts / 'sbox-cm.log')
            wait_until(lambda: SOCKET_PATH.exists(), 20,
                       'sbox-cm AF_UNIX socket')
            q.check(stat.S_ISSOCK(os.lstat(SOCKET_PATH).st_mode),
                    'sbox-cm socket is not a socket')
            mode = stat.S_IMODE(os.lstat(SOCKET_PATH).st_mode)
            q.check(mode == 0o660, 'sbox-cm socket mode %o' % mode)
            pwd, grp = sboxweb_ids()
            q.check(os.lstat(SOCKET_PATH).st_gid == grp.gr_gid,
                    'sbox-cm socket group is not sboxweb')

    def probe_daemon(self):
        with self.qualification.stage('daemon-socket-probe') as _record:
            q = self.qualification
            q.check(self.daemon is not None and self.daemon.alive(),
                    'sbox-cm daemon is not running: %r %r' %
                    (self.daemon.exit_code() if self.daemon else None,
                     self.daemon.log_tail(2000) if self.daemon else ''))
            listing = run(['ls', '-ln', str(SOCKET_PATH.parent)], check=False)
            print('== /run/sbox-cm listing\n' +
                  listing.stdout.decode('utf-8', 'replace'), flush=True)
            for path in ('/run', '/run/sbox-cm', str(SOCKET_PATH)):
                meta = run(['stat', '-c', '%A %a %u %g %n', path], check=False)
                print('== stat ' + path + ' :: ' +
                      meta.stdout.decode('utf-8', 'replace').strip(), flush=True)
            identity = monitor_run(['id'], timeout=10)
            print('== monitor identity :: ' +
                  identity.stdout.decode('utf-8', 'replace').strip(),
                  flush=True)
            code = (
                'import os,socket,sys\n'
                'print("euid",os.geteuid(),"egid",os.getegid(),'
                '"groups",os.getgroups())\n'
                'for path in ("/run","/run/sbox-cm"):\n'
                '    st=os.stat(path);print(path,oct(st.st_mode),st.st_uid,st.st_gid)\n'
                'st=os.stat(sys.argv[1]);print(sys.argv[1],oct(st.st_mode),'
                'st.st_uid,st.st_gid,st.st_nlink)\n'
                'try:\n'
                '    probe=socket.socket(socket.AF_UNIX)\n'
                '    probe.connect(sys.argv[1])\n'
                '    print("CONNECTED")\n'
                'except OSError as exc:\n'
                '    print("ERRNO", exc.errno, exc)\n'
                '    raise\n'
            )
            result = monitor_run([sys.executable, '-c', code, str(SOCKET_PATH)],
                                 timeout=30)
            q.check(result.returncode == 0,
                    'the monitor identity cannot connect to the sbox-cm socket: '
                    '%r %r' % (result.stdout.decode('utf-8', 'replace'),
                               result.stderr.decode('utf-8', 'replace')))
            oracle = (
                'import sys\n'
                'sys.path.insert(0,%r)\n'
                'from web.e3rpc import E3RpcClient\n'
                'print(E3RpcClient(sys.argv[1]).call("management.status"))\n'
            ) % str(ORACLE_ROOT)
            result = monitor_run(
                [sys.executable, '-I', '-c', oracle, str(SOCKET_PATH)],
                timeout=30)
            print('== python e3 probe rc=%r out=%r err=%r' % (
                result.returncode, result.stdout.decode('utf-8', 'replace'),
                result.stderr.decode('utf-8', 'replace')), flush=True)

    def diagnose_live_proof(self):
        """Reproduce the provisioning live proof and print the exact answer.

        Enroll/revoke confirm by POSTing a signed empty body to the Monitor and
        requiring ``400 invalid_body`` (active) or ``401 unauthorized`` (retired).
        When that fails the closed code alone does not say why, so this records
        what the route actually answered.
        """
        with self.qualification.stage('diagnose-live-proof') as _record:
            q = self.qualification
            state_path = STATE_DIR / 'p6/devices.json'
            if not state_path.exists():
                print('== no p6 ledger yet; live-proof diagnosis skipped',
                      flush=True)
                return
            ledger = json.loads(state_path.read_bytes())
            if not ledger.get('records'):
                print('== empty p6 ledger; live-proof diagnosis skipped',
                      flush=True)
                return
            row = ledger['records'][0]
            from remote_probe import payload
            body = b'{}'
            sent = int(time.time())
            probe_run = os.urandom(16).hex()
            signature = payload.sign(bytes.fromhex(row['secret']),
                                     row['probe_id'], sent, probe_run, 1, body)
            status, headers, raw = Session().request(
                'POST', '/api/v1/remote-probes/ingest', body,
                cookie=False, csrf=False,
                headers=payload.headers(row['probe_id'], sent, probe_run, 1,
                                        signature))
            print('== live-proof answer: status=%r body=%r headers=%r' % (
                status, raw[:400], headers), flush=True)
            q.check(status == 400 and raw == b'{"error":"invalid_body"}',
                    'the provisioning live proof expected 400 invalid_body from '
                    'the configured ingest route; got %r/%r' % (status, raw[:200]))
            print('== registry config: %r' % (
                (MONITOR_CONFIG / 'remote-probes.json').read_bytes()[:400]
                if (MONITOR_CONFIG / 'remote-probes.json').exists()
                else 'ABSENT'), flush=True)
            listing = run(['ls', '-ln', str(MONITOR_CONFIG)], check=False)
            print('== /etc/singbox-monitor\n' +
                  listing.stdout.decode('utf-8', 'replace'), flush=True)
            q.check(status != 404,
                    'the running service still reports the ingest plane DARK '
                    'after enrollment published the registry')

    def start_service(self):
        with self.qualification.stage('start-service') as _record:
            q = self.qualification
            pwd, _grp = sboxweb_ids()
            self.service = Process(
                'um-monitor-service',
                [self.monitor_bin, '--data-dir', MONITOR_DATA,
                 '--listen', '127.0.0.1', '--port', MONITOR_PORT,
                 '--management-socket', SOCKET_PATH,
                 '--p6-artifact-dir', ARTIFACT_DIR,
                 '--p6-distribution-root', DIST_ROOT,
                 '--p6-quality-root', QUALITY_ROOT,
                 '--monitor-version', 'g2b-business-qualification',
                 '--verbose'],
                user=SERVICE_USER,
                log_path=self.artifacts / 'um-monitor-service.log')
            session = Session()
            wait_until(lambda: session.request('GET', '/api/v1/session',
                                               cookie=False)[0] == 200,
                       20, 'formal service session route')
            q.check(self.service.proc.poll() is None, 'service exited during startup')

    # -- P6 -----------------------------------------------------------------

    def dark_then_p6(self):
        session = Session()
        with self.qualification.stage('p6-dark-and-login') as _record:
            q = self.qualification
            status, _headers, raw = session.request(
                'POST', '/api/v1/remote-probes/ingest', b'{}')
            q.check(status == 404,
                    'DARK ingest answered %s, want 404 (%r)' % (status, raw[:200]))
            anonymous = Session().json_request('GET', '/api/v1/session')
            q.check(anonymous[0] == 200,
                    'anonymous session answered %s' % anonymous[0])
            q.check(anonymous[2].get('authenticated') is False,
                    'anonymous session reports authenticated')
            document = session.login()
            q.check(document.get('authenticated') is True,
                    'session not authenticated after login')
            q.check(document.get('step_up_active') is True,
                    'login did not grant the session-wide step-up')
            save_artifact('session.json', json.dumps(document).encode())

        with self.qualification.stage('p6-management-activate') as _record:
            q = self.qualification
            status, _headers, payload, raw = session.json_request(
                'POST', '/api/v1/management/activate', {})
            q.check(status == 200, 'management.activate=%s %r' % (status, raw[:400]))
            q.check((payload.get('data') or {}).get('management_state') ==
                    'active',
                    'management.activate did not report active: %r' % payload)
            # The gate the P6 routes actually use is a FRESH management.status
            # whose helper is clean; the first status call after activation may
            # still serve the pre-activation snapshot for up to one TTL.
            deadline = time.monotonic() + 10
            while True:
                status, _headers, status_payload, raw = session.json_request(
                    'GET', '/api/v1/management/status')
                q.check(status == 200,
                        'management.status=%s %r' % (status, raw[:400]))
                data = status_payload.get('data') or {}
                helper = data.get('helper') or {}
                if helper.get('reconcile') == 'clean' and \
                        data.get('management_active') is True:
                    break
                q.check(time.monotonic() < deadline,
                        'management plane never turned fresh/active: %r' % data)
                time.sleep(0.25)

        with self.qualification.stage('p6-enroll-list-resume') as _record:
            q = self.qualification
            status, _headers, payload, raw = session.json_request(
                'POST', '/api/v1/clients/probes/enroll',
                {'name': CLIENT_NAME, 'device': DEVICE_ONE,
                 'site_label': 'office', 'path_label': 'lab'},
                headers={'Idempotency-Key': 'g2b-enrollment-000001'})
            q.check(status == 200, 'probe.enroll=%s %r' % (status, raw[:400]))
            enrolled = payload['data']
            q.check(enrolled['desired'] == 'active' and
                    enrolled['verified'] == 'active',
                    'enrollment not active: %r' % enrolled)
            q.check(enrolled['server_id'] == self.binding['server_id'],
                    'enrollment server_id does not match the binding')
            q.check(enrolled['certificate_sha256'] ==
                    self.binding['certificate_sha256'],
                    'enrollment certificate pin does not match the binding')
            q.check(enrolled['ingest_url'] == self.binding['ingest_url'],
                    'enrollment ingest_url does not match the binding')
            self.probe_id = enrolled['probe_id']
            save_artifact('p6-enroll.json', raw)

            status, _headers, payload, raw = session.json_request(
                'POST', '/api/v1/clients/probes/list', {'name': CLIENT_NAME})
            q.check(status == 200, 'probe.list=%s %r' % (status, raw[:400]))
            devices = payload['data']['devices']
            q.check(len(devices) == 1 and
                    devices[0]['probe_id'] == self.probe_id,
                    'probe.list did not project the enrolled device')
            q.check('secret' not in json.dumps(payload),
                    'probe.list leaked a secret field')
            save_artifact('p6-list.json', raw)

            status, _headers, payload, raw = session.json_request(
                'POST', '/api/v1/clients/probes/resume',
                {'name': CLIENT_NAME, 'device': DEVICE_ONE})
            q.check(status == 200, 'probe.resume=%s %r' % (status, raw[:400]))
            q.check(payload['data']['probe_id'] == self.probe_id,
                    'resume changed the probe identity')
            save_artifact('p6-resume.json', raw)
            self.ledger = json.loads(
                (STATE_DIR / 'p6/devices.json').read_bytes())

    def publish(self):
        with self.qualification.stage('publish-authorities') as _record:
            q = self.qualification
            self.release, archive, current = publish_windows_release(
                self.manifest, self.agent)
            save_artifact('windows-installer.zip', archive)
            save_artifact('windows-current.json',
                          json.dumps(current, sort_keys=True).encode())
            (self.publisher, self.quality_publication, self.software,
             self.notices, self.receiver) = publish_quality_release(ARTIFACT_DIR)
            q.check(self.quality_publication['prepared_devices'] == 1,
                    'quality publication prepared %r devices' %
                    (self.quality_publication.get('prepared_devices'),))

    def downloads(self):
        session = Session()
        session.login()
        with self.qualification.stage('p6-client-bundle') as _record:
            q = self.qualification
            status, _headers, payload, raw = session.json_request(
                'POST', '/api/v1/clients/export', {'name': CLIENT_NAME})
            q.check(status == 200, 'client.export=%s' % status)
            export_yaml = raw
            self.export_yaml = export_yaml
            save_artifact('export-%s.yaml' % CLIENT_NAME, export_yaml)

            status, headers, raw = session.request(
                'POST', '/api/v1/clients/bundle',
                {'name': CLIENT_NAME, 'device': DEVICE_ONE})
            q.check(status == 200, 'client.bundle=%s %r' % (status, raw[:400]))
            q.check(headers.get('content-type') == 'application/zip',
                    'client.bundle content-type %r' % headers.get('content-type'))
            q.check(CLIENT_NAME + '-' + DEVICE_ONE + '-client-bundle.zip' in
                    headers.get('content-disposition', ''),
                    'client.bundle filename is wrong')
            q.check(int(headers['content-length']) == len(raw),
                    'client.bundle Content-Length is not the body length')
            q.check('no-store' in headers.get('cache-control', ''),
                    'client.bundle is cacheable')
            save_artifact('client-bundle.zip', raw)
            self.client_bundle = raw
            with zipfile.ZipFile(io.BytesIO(raw)) as archive:
                names = set(archive.namelist())
                q.check(names == {
                    CLIENT_NAME + '-mihomo.yaml', 'profile.json', 'ingest.key',
                    'server.pem', 'agent/p6-agent.pyz',
                    'agent/artifact.json', 'bundle.json', 'README.txt'},
                    'client.bundle entry set %r' % sorted(names))
                q.check(archive.read(CLIENT_NAME + '-mihomo.yaml') == export_yaml,
                        'client.bundle YAML differs from client.export')
                row = self.ledger['records'][0]
                q.check(archive.read('ingest.key') ==
                        (row['secret'] + '\n').encode(),
                        'client.bundle ingest.key is not the ledger secret')
                profile = json.loads(archive.read('profile.json'))
                q.check(profile['probe_id'] == row['probe_id'],
                        'client.bundle profile probe_id mismatch')
                q.check(profile['certificate_sha256'] ==
                        self.binding['certificate_sha256'],
                        'client.bundle profile certificate pin mismatch')
                q.check(archive.read('server.pem').decode('ascii').strip() ==
                        (MONITOR_CONFIG / 'p6-server.pem').read_text().strip(),
                        'client.bundle server.pem is not the published certificate')
                q.check(archive.read('agent/p6-agent.pyz') == self.agent,
                        'client.bundle agent artifact differs from the installed one')
                q.check(json.loads(archive.read('agent/artifact.json')) ==
                        self.manifest,
                        'client.bundle embedded artifact manifest mismatch')

        with self.qualification.stage('p6-windows-download') as _record:
            q = self.qualification
            status, headers, raw = session.request(
                'POST', '/api/v1/clients/windows', {})
            q.check(status == 200, 'windows.download=%s %r' % (status, raw[:400]))
            q.check(headers.get('x-p6-distribution-scope') == 'lab',
                    'windows.download scope header %r' %
                    headers.get('x-p6-distribution-scope'))
            q.check('p6-windows-lab.zip' in headers.get('content-disposition', ''),
                    'windows.download filename is wrong')
            release_dir = DIST_ROOT / json.loads(
                (DIST_ROOT / 'current.json').read_bytes())['archive_sha256']
            q.check(raw == (release_dir / 'windows-installer.zip').read_bytes(),
                    'windows.download is not the immutable release bytes')
            q.check(int(headers['content-length']) == len(raw),
                    'windows.download Content-Length mismatch')
            save_artifact('windows-download.zip', raw)

        with self.qualification.stage('p6-windows-bundle') as _record:
            q = self.qualification
            status, headers, raw = session.request(
                'POST', '/api/v1/clients/windows-bundle',
                {'name': CLIENT_NAME, 'device': DEVICE_ONE})
            q.check(status == 200, 'windows.bundle=%s %r' % (status, raw[:400]))
            q.check(headers.get('x-p6-distribution-scope') == 'lab',
                    'windows.bundle scope header missing')
            q.check(int(headers['content-length']) == len(raw),
                    'windows.bundle Content-Length mismatch')
            save_artifact('windows-bundle.zip', raw)
            with zipfile.ZipFile(io.BytesIO(raw)) as archive:
                source_names = set(self.release['files'])
                names = set(archive.namelist())
                q.check(names == source_names | {
                    'device-bundle.zip', CLIENT_NAME + '-mihomo.yaml',
                    'README-client.txt'},
                    'windows.bundle entry set %r' % sorted(names))
                for name in source_names:
                    q.check(archive.read(name) == self.release_archive_member(name),
                            'windows.bundle software member changed: %s' % name)
                q.check(archive.read(CLIENT_NAME + '-mihomo.yaml') ==
                        self.export_yaml,
                        'windows.bundle YAML mismatch')
                q.check(archive.read('README-client.txt').startswith(
                    '受控测试版，不能用于正式发布。'.encode()),
                    'windows.bundle README does not carry the lab warning')
                with zipfile.ZipFile(io.BytesIO(
                        archive.read('device-bundle.zip'))) as inner:
                    with zipfile.ZipFile(io.BytesIO(self.client_bundle)) as outer:
                        q.check(inner.namelist() == outer.namelist(),
                                'windows.bundle device-bundle entry set mismatch')
                        for name in outer.namelist():
                            q.check(inner.read(name) == outer.read(name),
                                    'windows.bundle device-bundle member differs: %s'
                                    % name)

        with self.qualification.stage('p6-quality-bundle') as _record:
            q = self.qualification
            status, headers, raw = session.request(
                'POST', '/api/v1/clients/quality-bundle',
                {'name': CLIENT_NAME, 'device': DEVICE_ONE})
            q.check(status == 200, 'quality.bundle=%s %r' % (status, raw[:400]))
            q.check(int(headers['content-length']) == len(raw),
                    'quality.bundle Content-Length mismatch')
            save_artifact('quality-bundle.zip', raw)
            with zipfile.ZipFile(io.BytesIO(raw)) as archive:
                q.check(set(archive.namelist()) == {
                    '质量切换.exe', CLIENT_NAME + '-mihomo.yaml',
                    'receiver-info.json', 'receiver-ca.pem',
                    'quality-package.json', '先看这里.txt', '第三方许可.txt'},
                    'quality.bundle entry set %r' % sorted(archive.namelist()))
                q.check(archive.read('质量切换.exe') == self.software,
                        'quality.bundle software bytes changed')
                q.check(archive.read('第三方许可.txt') == self.notices,
                        'quality.bundle notices changed')
                info = json.loads(archive.read('receiver-info.json'))
                q.check(sha256(archive.read('receiver-ca.pem')) ==
                        info['certificate_sha256'],
                        'quality.bundle CA pin does not match its bytes')
                descriptor = json.loads(archive.read('quality-package.json'))
                q.check(descriptor['client'] == CLIENT_NAME,
                        'quality.bundle descriptor client mismatch')
                if self.receiver['server'] is not None:
                    from web import quality_distribution as distribution
                    binding_id = distribution.binding_id(CLIENT_NAME, DEVICE_ONE)
                    q.check(self.receiver['server'].authorize(
                        'Bearer ' + info['token']) == binding_id,
                        'quality.bundle recipient token is not bound to the device')

    def release_archive_member(self, name):
        if not hasattr(self, '_archive_members'):
            release_dir = DIST_ROOT / json.loads(
                (DIST_ROOT / 'current.json').read_bytes())['archive_sha256']
            with zipfile.ZipFile(release_dir / 'windows-installer.zip') as archive:
                self._archive_members = {
                    member: archive.read(member) for member in archive.namelist()}
        return self._archive_members[name]

    # -- remote ingest ------------------------------------------------------

    def oracle_sample(self, probe_id, run, seq, epoch):
        slot = {'status': 'ok', 'latency_ms': 5, 'error_code': 'NONE'}
        return {
            'v': 1, 'probe_id': probe_id, 'run': run, 'seq': seq,
            'sample_epoch': epoch,
            'dns': dict(slot), 'https': dict(slot), 'vps_tcp': dict(slot),
            'egress': {'status': 'ok', 'latency_ms': 8, 'error_code': 'NONE',
                       'ip': '8.8.8.8', 'change': 'unknown'},
            'mihomo_api': {'status': 'ok'},
            'active': [{'role': 'reality', 'source': 'active_delay',
                        'outcome': 'ok', 'delay_ms': 82,
                        'test_id': 'g2b-business', 'independent': True}],
            'flags': {'truncated': False, 'source_unavailable': []},
        }

    def ingest(self, session, probe_id, secret_hex, run, seq, epoch,
               body=None, sent=None, sign_secret=None):
        from remote_probe import payload
        raw = body if body is not None else payload.encode_sample(
            self.oracle_sample(probe_id, run, seq, epoch))
        sent = int(time.time()) if sent is None else sent
        key = bytes.fromhex(sign_secret or secret_hex)
        signature = payload.sign(key, probe_id, sent, run, seq, raw)
        headers = payload.headers(probe_id, sent, run, seq, signature)
        status, response_headers, response = session.request(
            'POST', '/api/v1/remote-probes/ingest', raw, cookie=False,
            csrf=False, headers=headers)
        try:
            document = json.loads(response) if response else None
        except ValueError:
            document = None
        return status, document, response_headers, raw, sent, signature

    def remote_probe(self):
        row = self.ledger['records'][0]
        probe_id, secret = row['probe_id'], row['secret']
        run = 'c' * 32
        session = Session()
        now = int(time.time())
        with self.qualification.stage('remote-ingest-accepted-duplicate') as _record:
            q = self.qualification
            status, document, headers, body_one, sent, signature = self.ingest(
                session, probe_id, secret, run, 1, now)
            q.check(status == 200 and document == {'v': 1, 'result': 'accepted'},
                    'first sample=%s %r' % (status, document))
            status, document, headers, _body, _sent, _sig = self.ingest(
                session, probe_id, secret, run, 1, now)
            q.check(status == 200 and document == {'v': 1, 'result': 'duplicate'},
                    'byte-identical replay=%s %r' % (status, document))
            status, document, _h, body_two, _s, _sig = self.ingest(
                session, probe_id, secret, run, 2, now + 1)
            q.check(status == 200 and document == {'v': 1, 'result': 'accepted'},
                    'second sequence=%s %r' % (status, document))
            # A re-signed retry of an ALREADY-STORED body with a fresh transport
            # epoch is a duplicate, not a replay refusal.
            status, document, _h, _b, _s, _sig = self.ingest(
                session, probe_id, secret, run, 2, now + 1,
                body=body_two, sent=now + 2)
            q.check(status == 200 and document == {'v': 1, 'result': 'duplicate'},
                    're-signed duplicate=%s %r' % (status, document))
            status, document, _h, _b, _s, _sig = self.ingest(
                session, probe_id, secret, run, 3, now + 2)
            q.check(status == 200 and document == {'v': 1, 'result': 'accepted'},
                    'third sequence=%s %r' % (status, document))
            self.run = run
            self.remote_bodies = {1: body_one, 2: body_two}

        with self.qualification.stage('remote-oracle-store-verify') as _record:
            q = self.qualification
            report = self.verify_store(expect_run_max_seq=3,
                                       expect_receipt_count=3)
            q.check(report['status']['receipt_count'] == 3,
                    'store receipt_count=%r' % report['status']['receipt_count'])
            q.check(report['run']['max_seq'] == 3,
                    'store run max_seq=%r' % report['run']['max_seq'])
            for seq, body in self.remote_bodies.items():
                digest = report['receipts'].get(str(seq))
                q.check(digest == sha256(body),
                        'receipt %d digest %r != body sha256' % (seq, digest))
            save_artifact('remote-store-before-restart.json',
                          json.dumps(report, sort_keys=True).encode())
            self.store_report = report

        with self.qualification.stage('remote-restart-persistence') as _record:
            q = self.qualification
            exit_code = self.service.stop()
            q.check(exit_code == 0,
                    'service exited %r after SIGTERM, want 0' % (exit_code,))
            self.service.close()
            self.service = Process(
                'um-monitor-service',
                [self.monitor_bin, '--data-dir', MONITOR_DATA,
                 '--listen', '127.0.0.1', '--port', MONITOR_PORT,
                 '--management-socket', SOCKET_PATH,
                 '--p6-artifact-dir', ARTIFACT_DIR,
                 '--p6-distribution-root', DIST_ROOT,
                 '--p6-quality-root', QUALITY_ROOT,
                 '--monitor-version', 'g2b-business-qualification',
                 '--verbose'],
                user=SERVICE_USER,
                log_path=self.artifacts / 'um-monitor-service-restart.log')
            wait_until(lambda: Session().request(
                'GET', '/api/v1/session', cookie=False)[0] == 200,
                20, 'restarted service session route')
            session = Session()
            session.login()
            # Same bytes, fresh transport epoch: the durable receipt answers
            # duplicate across a process restart.
            status, document, _h, _b, _s, _sig = self.ingest(
                session, probe_id, secret, self.run, 2, now + 1,
                body=self.remote_bodies[2], sent=now + 20)
            q.check(status == 200 and document == {'v': 1, 'result': 'duplicate'},
                    'duplicate after restart=%s %r' % (status, document))
            status, document, _h, _b, _s, _sig = self.ingest(
                session, probe_id, secret, self.run, 4, now + 21)
            q.check(status == 200 and document == {'v': 1, 'result': 'accepted'},
                    'new sequence after restart=%s %r' % (status, document))
            report = self.verify_store(expect_run_max_seq=4,
                                       expect_receipt_count=4)
            q.check(report['run']['max_seq'] == 4,
                    'restart run max_seq=%r' % report['run']['max_seq'])
            q.check(report['run']['created_epoch'] ==
                    self.store_report['run']['created_epoch'],
                    'restart changed the run created_epoch')
            save_artifact('remote-store-after-restart.json',
                          json.dumps(report, sort_keys=True).encode())

        with self.qualification.stage('remote-ingest-negatives') as _record:
            q = self.qualification
            from remote_probe import payload
            # Equivocation: same (run, seq), different canonical body.
            equivocal = self.oracle_sample(probe_id, run, 2, now + 1)
            equivocal['dns']['latency_ms'] = 6
            status, document, _h, _raw, _s, _sig = self.ingest(
                session, probe_id, secret, run, 2, now + 1,
                body=payload.encode_sample(equivocal))
            q.check(status == 409 and document.get('error') == 'equivocation',
                    'equivocation=%s %r' % (status, document))
            # A sequence below the run high-water is refused even when no
            # receipt exists for that exact sequence.
            skipped_run = 'b' * 32
            for sequence in (1, 3):
                status, document, _h, _b, _s, _sig = self.ingest(
                    session, probe_id, secret, skipped_run, sequence,
                    now + sequence)
                q.check(status == 200 and document == {
                    'v': 1, 'result': 'accepted'},
                    'skipped run seq %d=%s %r' % (sequence, status, document))
            status, document, _h, _b, _s, _sig = self.ingest(
                session, probe_id, secret, skipped_run, 2, now + 2)
            q.check(status == 409 and document.get('error') ==
                    'sequence_not_increasing',
                    'sequence regression=%s %r' % (status, document))
            # Bad signature.
            status, document, _h, _b, _s, _sig = self.ingest(
                session, probe_id, 'b' * 64, run, 4, now + 3)
            q.check(status == 401 and document.get('error') == 'unauthorized',
                    'bad signature=%s %r' % (status, document))
            # Unknown probe id performs the same dummy-HMAC work and the same
            # closed authentication failure.
            status, document, _h, _b, _s, _sig = self.ingest(
                session, 'p6-' + 'f' * 32, secret, run, 4, now + 3)
            q.check(status == 401 and document.get('error') == 'unauthorized',
                    'unknown identity=%s %r' % (status, document))
            # Stale transport epoch (freshness is checked after HMAC).
            status, document, _h, _b, _s, _sig = self.ingest(
                session, probe_id, secret, run, 4, now + 3, sent=now - 400)
            q.check(status == 401 and document.get('error') == 'unauthorized',
                    'stale transport epoch=%s %r' % (status, document))
            # Non-canonical body: same valid JSON, spaces added, correctly signed.
            # The sample identity must match the headers, or the route answers
            # invalid_body before it ever re-encodes the body.
            canonical = payload.encode_sample(
                self.oracle_sample(probe_id, run, 5, now + 30))
            noncanonical = canonical.replace(b'":', b'": ', 1)
            status, document, _h, _b, _s, _sig = self.ingest(
                session, probe_id, secret, run, 5, now + 3,
                body=noncanonical)
            q.check(status == 400 and document.get('error') ==
                    'non_canonical_body',
                    'non-canonical body=%s %r' % (status, document))
            # A fresh run proves the monotonic epoch gate, then the window gate.
            fresh_run = 'f' * 32
            status, document, _h, _b, _s, _sig = self.ingest(
                session, probe_id, secret, fresh_run, 1, now)
            q.check(status == 200, 'fresh run first sample=%s %r' %
                    (status, document))
            status, document, _h, _b, _s, _sig = self.ingest(
                session, probe_id, secret, fresh_run, 2, now)
            q.check(status == 409 and document.get('error') ==
                    'sample_epoch_not_increasing',
                    'equal sample epoch=%s %r' % (status, document))
            old_run = 'a' * 32
            status, document, _h, _b, _s, _sig = self.ingest(
                session, probe_id, secret, old_run, 1, now - 8 * 86400)
            q.check(status == 400 and document.get('error') ==
                    'sample_epoch_out_of_range',
                    'sample epoch range=%s %r' % (status, document))
            # Framing: wrong media type.
            request = Session()
            status, _headers, raw = request.request(
                'POST', '/api/v1/remote-probes/ingest', b'{}',
                cookie=False, csrf=False,
                headers={'Content-Type': 'text/plain'})
            q.check(status == 400, 'wrong content-type=%s' % status)
            # Framing: oversized declared body.
            status, _headers, raw = request.request(
                'POST', '/api/v1/remote-probes/ingest', b'x' * 16385,
                cookie=False, csrf=False)
            q.check(status == 413, 'oversized body=%s' % status)

    def verify_store(self, expect_run_max_seq, expect_receipt_count):
        code = (
            'import json,sys\n'
            'sys.path.insert(0,%r)\n'
            'from web.remote_store import RemoteStore\n'
            'store=RemoteStore(%r);store.open()\n'
            'status=store.status()\n'
            'run=store.run_state(%r,%r)\n'
            'receipts={str(seq): store.receipt_hash(%r,%r,seq).hex() '
            'for seq in range(1,%d)}\n'
            'print(json.dumps({"status":status,"run":run,'
            '"receipts":receipts},default=str))\n'
            'store.close()\n'
        ) % (str(ORACLE_ROOT), str(MONITOR_DATA),
             self.ledger['records'][0]['probe_id'], self.run,
             self.ledger['records'][0]['probe_id'], self.run,
             expect_run_max_seq + 1)
        result = monitor_run([sys.executable, '-I', '-c', code], timeout=60)
        if result.returncode != 0:
            raise StageError('oracle store verification failed: %s' % (
                result.stderr.decode('utf-8', 'replace')[-4000:],))
        return json.loads(result.stdout.decode())

    def revoke_resume(self):
        session = Session()
        session.login()
        with self.qualification.stage('p6-revoke-refuse-resume') as _record:
            q = self.qualification
            status, _headers, payload, raw = session.json_request(
                'POST', '/api/v1/clients/probes/revoke',
                {'name': CLIENT_NAME, 'device': DEVICE_ONE,
                 'probe_id': self.probe_id})
            q.check(status == 200, 'probe.revoke=%s %r' % (status, raw[:400]))
            q.check(payload['data'] == {'revoked': True, 'count': 1},
                    'probe.revoke payload %r' % payload['data'])
            row = json.loads((STATE_DIR / 'p6/devices.json').read_bytes()
                             )['records'][0]
            q.check(row['desired'] == 'revoked',
                    'ledger desired=%r after revoke' % row['desired'])
            key_file = MONITOR_CONFIG / 'remote-probes.d' / (
                self.probe_id + '.key')
            q.check(not key_file.exists(),
                    'revoked identity key file still exists')

            status, document, _h, _b, _s, _sig = self.ingest(
                session, self.probe_id, row['secret'], self.run, 5,
                int(time.time()))
            q.check(status == 401 and document.get('error') == 'unauthorized',
                    'revoked ingest=%s %r' % (status, document))

            status, _headers, payload, raw = session.json_request(
                'POST', '/api/v1/clients/probes/resume',
                {'name': CLIENT_NAME, 'device': DEVICE_ONE})
            q.check(status == 409 and payload.get('code') == 'E_P6_REVOKED',
                    'resume of a revoked identity=%s %r' % (status, payload))

            # A second, independent device proves resume keeps identity+key.
            status, _headers, payload, raw = session.json_request(
                'POST', '/api/v1/clients/probes/enroll',
                {'name': CLIENT_NAME, 'device': DEVICE_TWO,
                 'site_label': 'office', 'path_label': 'lab'},
                headers={'Idempotency-Key': 'g2b-enrollment-000002'})
            q.check(status == 200, 'second enroll=%s %r' % (status, raw[:400]))
            second = payload['data']
            status, _headers, payload, raw = session.json_request(
                'POST', '/api/v1/clients/probes/resume',
                {'name': CLIENT_NAME, 'device': DEVICE_TWO})
            q.check(status == 200, 'second resume=%s %r' % (status, raw[:400]))
            q.check(payload['data']['probe_id'] == second['probe_id'],
                    'resume rotated the second device identity')
            ledger = json.loads((STATE_DIR / 'p6/devices.json').read_bytes())
            rows = {(row['device']): row for row in ledger['records']}
            q.check(rows[DEVICE_TWO]['desired'] == 'active',
                    'second device is not active after resume')
            status, document, _h, _b, _s, _sig = self.ingest(
                session, second['probe_id'], rows[DEVICE_TWO]['secret'],
                'd' * 32, 1, int(time.time()))
            q.check(status == 200 and document == {'v': 1, 'result': 'accepted'},
                    'second device ingest=%s %r' % (status, document))

    def negative_controls(self):
        session = Session()
        session.login()
        with self.qualification.stage('negative-auth-csrf-recipient-artifact') as _record:
            q = self.qualification
            # Authentication: no cookie.
            status, _headers, raw = Session().request(
                'POST', '/api/v1/clients/probes/list', {'name': CLIENT_NAME},
                cookie=False)
            q.check(status == 401, 'anonymous probe.list=%s' % status)
            # Step-up is a CONTRACT fact on this surface: a password login grants
            # the session-long step-up (Issue #67), so a logged-in session without
            # a step-up cannot be produced through the public HTTP surface. The
            # gate itself is pinned by the dispatcher unit/live tests; here the
            # state the gate depends on is asserted on the real session document.
            status, _headers, document, _raw = session.json_request(
                'GET', '/api/v1/session')
            q.check(status == 200 and document.get('step_up_active') is True,
                    'logged-in session does not carry the required step-up')
            # CSRF: authenticated cookie, no CSRF header.
            status, _headers, raw = session.request(
                'POST', '/api/v1/clients/probes/list', {'name': CLIENT_NAME},
                csrf=False)
            q.check(status == 403, 'missing CSRF=%s' % status)
            # Cross-origin: a foreign Origin is refused before any handler.
            status, _headers, raw = session.request(
                'POST', '/api/v1/clients/probes/list', {'name': CLIENT_NAME},
                headers={'Origin': 'https://evil.example'})
            q.check(status == 403, 'cross-origin=%s' % status)
            # Wrong recipient: a device that was never prepared.
            status, _headers, payload, raw = session.json_request(
                'POST', '/api/v1/clients/bundle',
                {'name': CLIENT_NAME, 'device': 'not-prepared'})
            q.check(status == 404 and payload.get('code') == 'E_P6_NOT_ENROLLED',
                    'unprepared recipient=%s %r' % (status, payload))
            # Wrong method closure on every P6 route.
            for path in ('/api/v1/clients/probes/list',
                         '/api/v1/clients/probes/enroll',
                         '/api/v1/clients/probes/revoke',
                         '/api/v1/clients/probes/resume',
                         '/api/v1/clients/bundle',
                         '/api/v1/clients/windows',
                         '/api/v1/clients/windows-bundle',
                         '/api/v1/clients/quality-bundle'):
                status, headers, _raw = session.request('GET', path)
                q.check(status == 405, 'GET %s=%s' % (path, status))
                q.check('POST' in headers.get('allow', ''),
                        '405 %s lacks Allow: POST (%r)' %
                        (path, headers.get('allow')))
            # Tampered artifact: corrupt the installed bytes; the artifact must be
            # refused BEFORE any client.bundle dispatch, then restored.
            artifact_file = ARTIFACT_DIR / 'p6-agent.pyz'
            original = artifact_file.read_bytes()
            try:
                with open(artifact_file, 'wb') as stream:
                    stream.write(original + b'tampered')
                os.chmod(artifact_file, 0o644)
                status, _headers, payload, raw = session.json_request(
                    'POST', '/api/v1/clients/bundle',
                    {'name': CLIENT_NAME, 'device': DEVICE_TWO})
                q.check(status == 503 and payload.get('code') == 'E_P6_ARTIFACT',
                        'tampered artifact=%s %r' % (status, payload))
            finally:
                with open(artifact_file, 'wb') as stream:
                    stream.write(original)
                os.chmod(artifact_file, 0o644)
            # And the restored artifact serves again.
            status, _headers, _payload, raw = session.json_request(
                'POST', '/api/v1/clients/bundle',
                {'name': CLIENT_NAME, 'device': DEVICE_TWO})
            q.check(status == 200, 'restored artifact bundle=%s' % status)

    # -- controlled negatives ----------------------------------------------

    def stub_negatives(self):
        with self.qualification.stage('negative-bundle-busy-and-result-unknown') as _record:
            q = self.qualification
            stub = StubE3(Path('/run/g2b-stub-e3.sock'))
            stub.delay_bundle = 3.0
            stub.lose_response_for = {'probe.enroll'}
            self.stub = stub
            stub_data = Path('/run/g2b-stub-data')
            if stub_data.exists():
                shutil.rmtree(stub_data)
            stub_data.mkdir(mode=0o700)
            from web.auth import AuthStore
            AuthStore(str(stub_data)).set_password(PASSWORD)
            pwd, grp = sboxweb_ids()
            for path in (stub_data, stub_data / 'auth.json'):
                os.chown(path, pwd.pw_uid, grp.gr_gid)
            os.chmod(stub_data, 0o700)
            self.stub_service = Process(
                'um-monitor-service-stub',
                [self.monitor_bin, '--data-dir', stub_data,
                 '--listen', '127.0.0.1', '--port', 19192,
                 '--management-socket', '/run/g2b-stub-e3.sock',
                 '--p6-artifact-dir', ARTIFACT_DIR,
                 '--p6-distribution-root', DIST_ROOT,
                 '--p6-quality-root', QUALITY_ROOT,
                 '--monitor-version', 'g2b-stub-negative'],
                user=SERVICE_USER,
                log_path=self.artifacts / 'um-monitor-service-stub.log')
            session = Session(port=19192)
            wait_until(lambda: session.request('GET', '/api/v1/session',
                                               cookie=False)[0] == 200,
                       20, 'stub service session route')
            session.login()
            status = [None]
            first = {}

            def slow_bundle():
                response = Session(port=19192)
                response.cookie = session.cookie
                response.csrf = session.csrf
                first['result'] = response.request(
                    'POST', '/api/v1/clients/bundle',
                    {'name': CLIENT_NAME, 'device': DEVICE_ONE})
            worker = threading.Thread(target=slow_bundle)
            worker.start()
            time.sleep(0.6)
            second = Session(port=19192)
            second.cookie = session.cookie
            second.csrf = session.csrf
            status, _headers, raw = second.request(
                'POST', '/api/v1/clients/bundle',
                {'name': CLIENT_NAME, 'device': DEVICE_ONE})
            worker.join(30)
            q.check(status == 429, 'concurrent bundle=%s %r' % (status, raw[:300]))
            document = json.loads(raw)
            q.check(document.get('code') == 'bundle_busy',
                    'concurrent bundle code=%r' % document.get('code'))
            q.check(first['result'][0] != 429,
                    'the first bundle was refused with busy')
            self.stub.delay_bundle = 0.0
            status, _headers, payload, raw = session.json_request(
                'POST', '/api/v1/clients/probes/enroll',
                {'name': CLIENT_NAME, 'device': DEVICE_ONE,
                 'site_label': 'office', 'path_label': 'lab'},
                headers={'Idempotency-Key': 'g2b-stub-enrollment-0001'})
            q.check(status == 504 and payload.get('code') == 'result_unknown',
                    'post-dispatch transport loss=%s %r' % (status, payload))
            q.check(payload.get('uncertain') is True,
                    'result_unknown does not carry uncertain=true')

    def tls_pinning(self):
        with self.qualification.stage('remote-tls-pinning') as _record:
            q = self.qualification
            if self.service is None:
                raise StageError('the plain-HTTP service was never started')
            # The P6 live proof is plaintext-only, so this leg runs last: restart
            # the SAME service with TLS and drive one authenticated ingest through
            # the real pinned Python transport.
            exit_code = self.service.stop()
            q.check(exit_code == 0, 'pre-TLS stop=%r' % (exit_code,))
            self.service.close()
            cert_dir = Path('/run/g2b-tls')
            if cert_dir.exists():
                shutil.rmtree(cert_dir)
            cert_dir.mkdir(mode=0o700)
            key = cert_dir / 'leaf.key'
            pem = cert_dir / 'leaf.pem'
            run(['openssl', 'req', '-x509', '-newkey', 'ec',
                 '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes',
                 '-keyout', key, '-out', pem, '-days', '2',
                 '-subj', '/CN=g2b-loopback',
                 '-addext', 'subjectAltName=IP:127.0.0.1'], check=True)
            pwd, grp = sboxweb_ids()
            os.chmod(cert_dir, 0o755)
            os.chmod(pem, 0o644)
            os.chmod(key, 0o644)
            for path in (pem, key):
                probe = monitor_run([sys.executable, '-c',
                                     'import sys;open(sys.argv[1],"rb").read();'
                                     'print("readable")', str(path)],
                                    timeout=10)
                q.check(probe.returncode == 0,
                        'the monitor identity cannot read %s: %r' % (
                            path, probe.stderr.decode('utf-8', 'replace')))
            self.service = Process(
                'um-monitor-service-tls',
                [self.monitor_bin, '--data-dir', MONITOR_DATA,
                 '--listen', '127.0.0.1', '--port', MONITOR_PORT,
                 '--tls-cert', pem, '--tls-key', key,
                 '--management-socket', SOCKET_PATH,
                 '--p6-artifact-dir', ARTIFACT_DIR,
                 '--p6-distribution-root', DIST_ROOT,
                 '--p6-quality-root', QUALITY_ROOT,
                 '--monitor-version', 'g2b-business-qualification-tls'],
                user=SERVICE_USER,
                log_path=self.artifacts / 'um-monitor-service-tls.log')
            wait_until(lambda: Session(scheme='https').request(
                'GET', '/api/v1/session', cookie=False)[0] == 200,
                20, 'TLS session route')
            from remote_probe import payload
            from remote_probe.pinned_transport import PinnedHttpsIngest
            certificate = pem.read_text()
            der = ssl.PEM_cert_to_DER_cert(certificate)
            pin = sha256(der)
            url = 'https://127.0.0.1:%d/api/v1/remote-probes/ingest' % MONITOR_PORT
            transport = PinnedHttpsIngest(url, certificate, pin)
            row = json.loads((STATE_DIR / 'p6/devices.json').read_bytes()
                             )['records']
            active = [item for item in row if item['device'] == DEVICE_TWO][0]
            body = payload.encode_sample(self.oracle_sample(
                active['probe_id'], 'e' * 32, 1, int(time.time())))
            sent = int(time.time())
            signature = payload.sign(bytes.fromhex(active['secret']),
                                     active['probe_id'], sent, 'e' * 32, 1, body)
            headers = payload.headers(active['probe_id'], sent, 'e' * 32, 1,
                                      signature)
            status, response = transport.post(body, headers)
            q.check(status == 200 and
                    json.loads(response) == {'v': 1, 'result': 'accepted'},
                    'pinned TLS ingest=%s %r' % (status, response[:300]))
            # A wrong pin must never be accepted as identity.
            rejected = False
            try:
                bad = PinnedHttpsIngest(url, certificate, '0' * 64)
                bad.post(body, headers)
            except Exception:                   # noqa: BLE001 - expected refusal
                rejected = True
            q.check(rejected, 'a wrong certificate pin was not refused')

    # -- teardown ----------------------------------------------------------

    def shutdown(self):
        for process in (self.service, self.stub_service):
            if process is not None:
                try:
                    process.stop()
                finally:
                    process.close()
        if self.stub is not None:
            self.stub.close()
        if self.daemon is not None:
            exit_code = self.daemon.stop()
            self.daemon.close()
            self.daemon_exit = exit_code
        receiver = getattr(self, 'receiver', None)
        if receiver and receiver.get('server') is not None:
            receiver['server'].shutdown()
            receiver['server'].server_close()

    def service_state(self):
        if self.service is None:
            return 'not started'
        if self.service.alive():
            return 'running'
        return 'exit=%r log=%r' % (self.service.exit_code(),
                                   self.service.log_tail(2000))

    def invoke(self, name, fn):
        """Run one phase; an escaping exception becomes a diagnosable stage."""
        if self.service is not None and not self.service.alive():
            with self.qualification.stage(name + ':service-dead'):
                raise StageError(self.service_state())
            return
        try:
            fn()
        except Exception:
            message = 'service=%s\n%s' % (
                self.service_state(), traceback.format_exc()[-5000:])
            with self.qualification.stage(name + ':error'):
                raise StageError(message)

    def run_lane(self):
        self.artifacts.mkdir(parents=True, exist_ok=True)
        self.invoke('preflight', self.preflight)
        self.invoke('prepare', self.prepare)
        if any(record['status'] == 'FAIL' for record in self.qualification.results):
            self.finish()
            return
        self.invoke('start-privileged', self.start_privileged)
        self.invoke('start-service', self.start_service)
        self.invoke('daemon-probe', self.probe_daemon)
        self.invoke('dark-then-p6', self.dark_then_p6)
        self.invoke('diagnose-live-proof', self.diagnose_live_proof)
        self.invoke('publish', self.publish)
        self.invoke('downloads', self.downloads)
        self.invoke('remote-probe', self.remote_probe)
        self.invoke('revoke-resume', self.revoke_resume)
        self.invoke('negative-controls', self.negative_controls)
        self.invoke('stub-negatives', self.stub_negatives)
        self.invoke('tls-pinning', self.tls_pinning)
        self.finish()

    def finish(self):
        git_head = run(['git', '-C', str(ROOT), 'rev-parse', 'HEAD'],
                       check=False).stdout.decode().strip()
        env_head = os.environ.get('G2B_HEAD', '').strip()
        head = git_head or env_head
        mismatch = bool(git_head and env_head and git_head != env_head)
        report = {
            'lane': 'g2b-business-e2e',
            'head': head,
            'git_head': git_head,
            'head_env': env_head,
            'head_mismatch': mismatch,
            'started_utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
            'stages': self.qualification.results,
            'overall': 'PASS' if self.qualification.ok() and not mismatch
                       else 'FAIL',
        }
        path = self.artifacts / 'g2b-business-e2e-report.json'
        path.write_text(json.dumps(report, indent=2) + '\n')
        print(json.dumps(report, indent=2))
        if report['overall'] != 'PASS':
            for process in (self.service, self.daemon, self.stub_service):
                if process is not None:
                    print('== %s log tail ==' % process.label)
                    print(process.log_tail(8000))
        print('overall: %s' % report['overall'])
        raise SystemExit(0 if report['overall'] == 'PASS' else 1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--monitor-bin', required=True)
    parser.add_argument('--engine-bin', required=True)
    parser.add_argument('--artifacts', required=True)
    args = parser.parse_args()
    global ARTIFACTS
    ARTIFACTS = Path(args.artifacts)
    lane = Lane(args.monitor_bin, args.engine_bin, ARTIFACTS)
    try:
        lane.run_lane()
    finally:
        lane.shutdown()


if __name__ == '__main__':
    main()
