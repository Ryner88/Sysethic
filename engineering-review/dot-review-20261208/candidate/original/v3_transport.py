"""Snapshot-bound manual transport candidate. Default is offline help.

No application imports. Operational execution requires root, --execute, a private
strict specification, its independently approved hash, and hidden credentials.
No snapshot creation, automatic discovery, retry, reset, migration or cleanup.
"""
import argparse
import contextlib
import ctypes
import datetime as dt
import getpass
import hashlib
import importlib
import json
import os
from pathlib import Path
import pwd
import re
import select
import signal
import socket
import stat
import subprocess
import sys
import tarfile
import threading
import time
import types
import warnings

OFFHOST = Path('/usr/local/lib/saaoe/saaoe_offhost.py')
RECOVERY = Path('/usr/local/lib/saaoe/saaoe_recovery.py')
OFFHOST_SHA = 'bfb291db766af78ac84295cf5cb09f795d13468658c2eef230da52db26fb961a'
RECOVERY_SHA = '78af78eaadbbe22fbb57d106c69492af66b3026b588c7913e30ba3306b001ae7'
SNAPSHOTS = Path('/var/lib/saaoe-backups')
OUTPUT = Path('/var/lib/saaoe-offhost')
ATTEMPTS = Path('/var/lib/saaoe-helper-rollbacks')
RECIPIENT_PATH = Path('/home/atlas/sysethic-recipient.txt')
RECIPIENT = 'age174rgvmlh02qhmhp03043nc7dmcqkt524kjktx94l0lq2mf77gpgsjvf4pu'
BUCKET = '8e1fa189581d278ca2150e1b'
BUCKET_NAME = 'sysethic-recovery'
PREFIX, KEY_PREFIX = 'production/backups/', 'production/'
COMMIT = 'a9e4ed59ae91d9964e5a5d1d7f8a2c44536222cb'
LEGACY_ID = '20261010T010740Z-a79bb5cc-aca68208acb6461e90c2c514a43902dd'
SPEC_FIELDS = {
    'format', 'operation_id', 'bundle_id', 'bundle_path', 'manifest_sha256',
    'database_sha256', 'release_sha256', 'qualification_path', 'qualification_sha256',
    'recipient_path', 'recipient', 'recipient_sha256', 'offhost_helper_sha256',
    'recovery_helper_sha256', 'attempt_directory', 'production_database_path',
    'production_database_device', 'production_database_inode', 'deployment_path',
    'deployment_commit', 'backup_started_at_utc', 'backup_completed_at_utc',
    'upload_start_max_age_seconds', 'readback_max_age_seconds', 'bucket_id',
    'bucket_name', 'authorized_key_prefix', 'destination_prefix', 'uploader_key_name',
    'uploader_key_id_sha256', 'uploader_expiration_utc', 'uploader_minimum_remaining_seconds'
}
EVIDENCE_FIELDS = {
    'format', 'bundle', 'commit', 'backup_started_at_utc', 'backup_completed_at_utc',
    'manifest_sha256', 'artifact_sha256', 'schema_sha256', 'verification_sha256',
    'integrity', 'schema_preflight', 'archive_allowlist', 'configuration_included',
    'source_device', 'source_inode', 'auxiliary_file_sha256'
}


class Stop(RuntimeError):
    pass


def require(ok, reason):
    if not ok:
        raise Stop(reason)


def now():
    return dt.datetime.now(dt.timezone.utc)


def timestamp(value):
    require(isinstance(value, str), 'utc_timestamp_required')
    try:
        result = dt.datetime.fromisoformat(value.replace('Z', '+00:00'))
    except ValueError:
        raise Stop('utc_timestamp_required') from None
    require(result.tzinfo is not None and result.utcoffset() == dt.timedelta(0), 'utc_timestamp_required')
    return result


def sha(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def pairs(items):
    result = {}
    for key, value in items:
        require(key not in result, 'duplicate_json_field')
        result[key] = value
    return result


def parse(data):
    try:
        return json.loads(data, object_pairs_hook=pairs)
    except (ValueError, UnicodeError):
        raise Stop('invalid_json') from None


def no_links(path):
    path = Path(path)
    require(path.is_absolute(), 'absolute_path_required')
    require(not any(p.is_symlink() for p in [path, *path.parents]), 'symlink_rejected')
    return path


def private_file(path, owners, expected=None, limit=None):
    path = no_links(path)
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid in owners
            and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1,
            'private_regular_file_required')
    require(limit is None or info.st_size <= limit, 'file_size_limit')
    if expected is not None:
        require(sha(path) == expected, 'source_hash_mismatch')
    return path


def validate_spec(spec):
    require(isinstance(spec, dict) and set(spec) == SPEC_FIELDS, 'unknown_or_missing_spec_fields')
    require(spec['format'] == 'sysethic-fresh-transport-v1', 'unsupported_spec_format')
    for key in ['operation_id', 'bundle_id', 'uploader_key_name']:
        require(isinstance(spec[key], str), 'invalid_identity_type')
    require(re.fullmatch(r'[a-f0-9]{32}', spec['operation_id']), 'invalid_operation_id')
    require(re.fullmatch(r'[0-9]{8}T[0-9]{6}Z-[a-f0-9]{8}', spec['bundle_id']), 'invalid_bundle_id')
    require(spec['bundle_id'] not in {'20261010T010740Z-a79bb5cc', '20261107T011110Z-d16792fa'},
            'historical_snapshot_prohibited')
    for key in SPEC_FIELDS:
        if key.endswith('_sha256'):
            require(isinstance(spec[key], str) and re.fullmatch(r'[a-f0-9]{64}', spec[key]), 'required_sha256')
    bundle = SNAPSHOTS / spec['bundle_id']
    fixed = {
        'bundle_path': str(bundle), 'qualification_path': str(bundle / 'snapshot-qualification.json'),
        'recipient_path': str(RECIPIENT_PATH), 'recipient': RECIPIENT,
        'recipient_sha256': hashlib.sha256(RECIPIENT.encode()).hexdigest(),
        'offhost_helper_sha256': OFFHOST_SHA, 'recovery_helper_sha256': RECOVERY_SHA,
        'attempt_directory': str(ATTEMPTS / ('fresh-transport-' + spec['operation_id'])),
        'production_database_path': '/opt/saaoe/data/saaoe.db',
        'production_database_device': 64770, 'production_database_inode': 572213,
        'deployment_path': '/opt/saaoe', 'deployment_commit': COMMIT,
        'upload_start_max_age_seconds': 900, 'readback_max_age_seconds': 3600,
        'bucket_id': BUCKET, 'bucket_name': BUCKET_NAME, 'authorized_key_prefix': KEY_PREFIX,
        'destination_prefix': PREFIX, 'uploader_minimum_remaining_seconds': 7200
    }
    for key, value in fixed.items():
        require(type(spec[key]) is type(value) and spec[key] == value, 'fixed_spec_binding_mismatch')
    require(re.fullmatch(r'sysethic-production-uploader-[A-Za-z0-9_-]+', spec['uploader_key_name']),
            'invalid_uploader_reference')
    started, completed = timestamp(spec['backup_started_at_utc']), timestamp(spec['backup_completed_at_utc'])
    require(started <= completed, 'snapshot_interval_invalid')
    try:
        identity_time = dt.datetime.strptime(spec['bundle_id'].split('-')[0], '%Y%m%dT%H%M%SZ').replace(tzinfo=dt.timezone.utc)
    except ValueError:
        raise Stop('invalid_bundle_time') from None
    require(started - dt.timedelta(seconds=1) <= identity_time <= completed, 'bundle_time_outside_snapshot_interval')
    require(timestamp(spec['uploader_expiration_utc']) > completed, 'credential_expiration_invalid')
    return spec


def freshness(spec, first_upload=False, clock=now):
    current = clock()
    started, completed = timestamp(spec['backup_started_at_utc']), timestamp(spec['backup_completed_at_utc'])
    require(current >= completed, 'snapshot_time_in_future')
    limit = spec['upload_start_max_age_seconds'] if first_upload else spec['readback_max_age_seconds']
    require((current - started).total_seconds() <= limit, 'freshness_deadline_exceeded')
    require(current < timestamp(spec['uploader_expiration_utc']), 'uploader_expired')


def validate_bundle(spec, owners):
    bundle = no_links(spec['bundle_path'])
    info = bundle.stat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid in owners and stat.S_IMODE(info.st_mode) == 0o700,
            'private_bundle_required')
    expected = {'manifest.json', 'database.sqlite3', 'release.tar.gz', 'verification.json', 'snapshot-qualification.json'}
    present = {p.name for p in bundle.iterdir()}
    auxiliary = present - expected
    require(expected <= present and auxiliary <= {'database.sqlite3-wal', 'database.sqlite3-shm'},
            'incomplete_or_unexpected_bundle')
    auxiliary_hashes = {}
    for name in sorted(auxiliary):
        path = private_file(bundle / name, owners)
        require(path.stat().st_size == (0 if name.endswith('-wal') else 32768), 'nonempty_wal_or_unexpected_shm')
        auxiliary_hashes[name] = sha(path)
    pins = {'manifest.json': spec['manifest_sha256'], 'database.sqlite3': spec['database_sha256'],
            'release.tar.gz': spec['release_sha256'], 'snapshot-qualification.json': spec['qualification_sha256']}
    for name in expected:
        private_file(bundle / name, owners, pins.get(name))
    manifest = parse((bundle / 'manifest.json').read_bytes())
    require(manifest['commit'] == spec['deployment_commit'] and manifest['configuration_backup'] == 'not_included'
            and manifest['sha256'] == {'database.sqlite3': spec['database_sha256'], 'release.tar.gz': spec['release_sha256']},
            'manifest_binding_mismatch')
    created = timestamp(manifest['created_at'])
    require(timestamp(spec['backup_started_at_utc']) <= created <= timestamp(spec['backup_completed_at_utc']),
            'manifest_time_outside_snapshot_interval')
    evidence = parse((bundle / 'snapshot-qualification.json').read_bytes())
    require(isinstance(evidence, dict) and set(evidence) == EVIDENCE_FIELDS, 'unknown_or_missing_evidence_fields')
    fixed = {'format': 'sysethic-snapshot-qualification-v1', 'bundle': spec['bundle_id'],
             'commit': spec['deployment_commit'], 'backup_started_at_utc': spec['backup_started_at_utc'],
             'backup_completed_at_utc': spec['backup_completed_at_utc'], 'manifest_sha256': spec['manifest_sha256'],
             'artifact_sha256': manifest['sha256'], 'schema_sha256': manifest['schema_sha256'],
             'verification_sha256': sha(bundle / 'verification.json'), 'integrity': 'ok', 'schema_preflight': 'ok',
             'archive_allowlist': 'ok', 'configuration_included': False,
             'source_device': spec['production_database_device'], 'source_inode': spec['production_database_inode'],
             'auxiliary_file_sha256': auxiliary_hashes}
    require(evidence == fixed, 'qualification_binding_mismatch')
    verification = parse((bundle / 'verification.json').read_bytes())
    require(verification['bundle'] == spec['bundle_id'] and verification['commit'] == spec['deployment_commit']
            and verification['integrity'] == verification['schema_preflight'] == 'ok', 'verification_binding_mismatch')
    return bundle


def scan_packages(output, offhost):
    """Read existing journals using the pinned helper as the schema authority.

    Called as saaoe under the output lock, before authentication or sealing.
    Existing package lock inodes must exist; never create missing old locks.
    """
    no_links(output)
    scope = types.SimpleNamespace(bucket=BUCKET, prefix=PREFIX)
    for package in Path(output).iterdir():
        require(not package.is_symlink(), 'output_symlink')
        if package.name == '.upload.lock':
            continue
        require(not package.name.startswith('.pending-'), 'pending_package_requires_review')
        require(package.is_dir(), 'unexpected_output_entry')
        owners = {0, os.geteuid()}
        pi = package.stat()
        require(pi.st_uid == os.geteuid() and stat.S_IMODE(pi.st_mode) == 0o700, 'private_package_required')
        private_file(package / 'seal.json', owners, limit=65536)
        seal = parse((package / 'seal.json').read_bytes())
        if package.name == LEGACY_ID and seal.get('upload_protocol') is None:
            continue
        require(seal.get('upload_protocol') == 2, 'unexpected_legacy_package')
        require((package / 'upload-intent.json').is_file() and (package / 'upload-receipt.json').is_file(),
                'unfinished_package_requires_review')
        for name in ['.upload.lock', 'seal.json', 'upload-intent.json', 'upload-receipt.json']:
            private_file(package / name, owners, limit=65536)
        with offhost.upload_lock(package):
            try:
                package, record, cipher = offhost.upload_package(package)
            except offhost.Failure:
                raise Stop('invalid_protocol2_package') from None
            before = parse((package / 'upload-intent.json').read_bytes())
            try:
                # create=False cannot publish or repair a journal. The helper enforces
                # exact fields/format, bindings, ID types/lengths and completion state.
                state = offhost.upload_intent(package, record, scope, create=False)
            except offhost.Failure:
                raise Stop('invalid_protocol2_journal') from None
            require(state == before, 'journal_changed_during_validation')
            require(state['ciphertext_status'] == state['marker_status'] == 'acknowledged',
                    'uncertain_protocol2_state')
            require(record['package_id'] == package.name, 'existing_package_identity_mismatch')
            receipt = parse((package / 'upload-receipt.json').read_bytes())
            completion = state['completion']
            timestamp(completion['remote_verified_at'])
            marker_hash = hashlib.sha256((json.dumps(completion, sort_keys=True, indent=2) + '\n').encode()).hexdigest()
            require(receipt == dict(completion, completion_file_id=state['completion_file_id'],
                                    completion_sha256=marker_hash), 'existing_receipt_integrity_mismatch')


def guard_attempt(path, spec_hash):
    path = no_links(path)
    require(not os.path.lexists(path), 'attempt_path_occupied_no_retry')
    try:
        path.mkdir(mode=0o700)
    except FileExistsError:
        raise Stop('attempt_path_occupied_no_retry') from None
    durable_json(path / 'attempt-intent.json', {'spec_sha256': spec_hash, 'created_at_utc': now().isoformat(),
                                               'automatic_retry_authorized': False})
    sync_directory(path.parent)
    return path


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def durable_json(path, value):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as stream:
        json.dump(value, stream, sort_keys=True, indent=2)
        stream.write('\n'); stream.flush(); os.fsync(stream.fileno())
    sync_directory(Path(path).parent)


def command(*args):
    return subprocess.check_output(args, text=True, stderr=subprocess.DEVNULL).strip()


def service_state():
    state = {k: command('systemctl', 'show', 'saaoe.service', '-p', k, '--value')
             for k in ['ActiveState', 'MainPID', 'NRestarts', 'InvocationID']}
    require(state['ActiveState'] == 'active' and int(state['MainPID']) > 0, 'service_not_active')
    require(command('curl', '--silent', '--show-error', '--max-time', '10', '-o', '/dev/null', '-w', '%{http_code}',
                    'http://127.0.0.1:5001/healthz') == '200', 'service_health_failed')
    require(command('systemctl', 'show', 'saaoe-backup.timer', '-p', 'UnitFileState', '--value') == 'disabled'
            and command('systemctl', 'show', 'saaoe-backup.timer', '-p', 'ActiveState', '--value') == 'inactive',
            'timer_state_mismatch')
    require(command('systemctl', 'show', 'saaoe-backup.service', '-p', 'ActiveState', '--value') == 'inactive',
            'backup_job_active')
    return state


def verify_helpers(spec):
    for path, expected in [(OFFHOST, spec['offhost_helper_sha256']), (RECOVERY, spec['recovery_helper_sha256'])]:
        no_links(path); info = path.stat()
        require(stat.S_ISREG(info.st_mode) and info.st_uid == info.st_gid == 0
                and stat.S_IMODE(info.st_mode) == 0o644 and sha(path) == expected, 'installed_helper_mismatch')


def selected_database_path(stream, home):
    selected, buffered = {}, b''
    while True:
        chunk = stream.read(4096)
        if not chunk:
            break
        buffered += chunk
        fields = buffered.split(b'\0'); buffered = fields.pop()
        for field in fields:
            key, separator, value = field.partition(b'=')
            if separator and key in {b'SAAOE_DATABASE_PATH', b'SAAOE_DB_PATH'}:
                selected[key] = value
    if buffered:
        key, separator, value = buffered.partition(b'=')
        if separator and key in {b'SAAOE_DATABASE_PATH', b'SAAOE_DB_PATH'}:
            selected[key] = value
    raw = selected.get(b'SAAOE_DATABASE_PATH') or selected.get(b'SAAOE_DB_PATH')
    require(raw is not None, 'active_database_setting_unverified')
    value = raw.decode('utf-8', 'strict')
    require(re.fullmatch(r'[A-Za-z0-9_./~-]+', value), 'active_database_setting_not_local_path')
    if value.startswith('~'):
        require(value == '~' or value.startswith('~/'), 'unsupported_home_reference')
        value = home + value[1:]
    path = Path(value)
    if not path.is_absolute():
        path = Path('/opt/saaoe') / path
    return no_links(path).resolve(strict=True)


def live_binding(spec):
    path = no_links(spec['production_database_path']); info = path.stat()
    owner = pwd.getpwnam('saaoe')
    require(stat.S_ISREG(info.st_mode) and info.st_uid == owner.pw_uid and info.st_gid == owner.pw_gid
            and stat.S_IMODE(info.st_mode) == 0o600
            and (info.st_dev, info.st_ino) == (spec['production_database_device'], spec['production_database_inode']),
            'production_source_binding_changed')
    pid = int(command('systemctl', 'show', 'saaoe.service', '-p', 'MainPID', '--value'))
    require(pid > 0, 'active_service_pid_required')
    with open('/proc/' + str(pid) + '/environ', 'rb') as stream:
        configured = selected_database_path(stream, owner.pw_dir)
    require(configured == path.resolve(strict=True), 'active_database_path_changed')
    commit = command('sudo', '-n', '-u', 'saaoe', 'env', 'GIT_OPTIONAL_LOCKS=0', 'git', '-c', 'core.fsmonitor=false',
                     '-C', spec['deployment_path'], 'rev-parse', 'HEAD')
    dirty = command('sudo', '-n', '-u', 'saaoe', 'env', 'GIT_OPTIONAL_LOCKS=0', 'git', '-c', 'core.fsmonitor=false',
                    '-C', spec['deployment_path'], 'status', '--porcelain', '--untracked-files=no')
    require(commit == spec['deployment_commit'] and not dirty, 'deployment_binding_changed')


def preservation_fingerprint(paths):
    rows = []
    for root in paths:
        root = no_links(root)
        require(root.exists(), 'preserved_evidence_missing')
        for path in sorted([root, *root.rglob('*')]) if root.is_dir() else [root]:
            no_links(path); info = path.lstat()
            require(stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode), 'unexpected_preserved_entry')
            rows.append([str(path), info.st_mode, info.st_uid, info.st_gid, info.st_size, info.st_mtime_ns,
                         info.st_ino, sha(path) if path.is_file() else None])
    return hashlib.sha256(json.dumps(rows, sort_keys=True).encode()).hexdigest()


def transport_class(offhost, spec, clock=now, parent_guard=None):
    require(callable(parent_guard), 'parent_guard_required')
    class ScopedTransport(offhost.B2):
        def __init__(self):
            self.authoritative_expiry = None
            self.upload_started_at = None
            self.sent_names = []
            self.next_upload_url = None
            super().__init__(spec['bucket_id'], spec['destination_prefix'], 'upload',
                             key_prefix=spec['authorized_key_prefix'])
            require(self.authoritative_expiry == timestamp(spec['uploader_expiration_utc']), 'credential_expiry_mismatch')
            require((self.authoritative_expiry - clock()).total_seconds() >= spec['uploader_minimum_remaining_seconds'],
                    'credential_operating_margin_insufficient')
            buckets = self.request(self.api + '/b2api/v2/b2_list_buckets',
                                   json.dumps({'accountId': self.account_id, 'bucketId': self.bucket}).encode(),
                                   {'Authorization': self.token, 'Content-Type': 'application/json'})['buckets']
            require(len(buckets) == 1 and buckets[0].get('bucketName') == spec['bucket_name'], 'bucket_name_mismatch')

        def request(self, url, *args, **kwargs):
            parent_guard()
            freshness(spec, clock=clock)
            if self.next_upload_url is not None and url == self.next_upload_url:
                freshness(spec, first_upload=self.upload_started_at is None, clock=clock)
                if self.upload_started_at is None:
                    self.upload_started_at = clock().isoformat()
                self.next_upload_url = None
            parent_guard()
            result = super().request(url, *args, **kwargs)
            parent_guard()
            if url.endswith('/b2api/v2/b2_get_upload_url'):
                self.next_upload_url = result.get('uploadUrl')
            if url == 'https://api.backblazeb2.com/b2api/v4/b2_authorize_account':
                expiry = result.get('applicationKeyExpirationTimestamp')
                require(type(expiry) is int and expiry > 0, 'finite_authoritative_expiry_required')
                self.authoritative_expiry = dt.datetime.fromtimestamp(expiry / 1000, tz=dt.timezone.utc)
                require(self.authoritative_expiry == timestamp(spec['uploader_expiration_utc']), 'credential_expiry_mismatch')
            freshness(spec, clock=clock)
            return result

        def upload(self, path, name):
            parent_guard()
            # Each expected object can be transmitted at most once in this process.
            require(name not in self.sent_names and len(self.sent_names) < 2, 'duplicate_transmission_blocked')
            freshness(spec, first_upload=self.upload_started_at is None, clock=clock)
            self.sent_names.append(name)
            return super().upload(path, name)
    return ScopedTransport


def transport_package(spec, offhost, transport=None, age='/usr/bin/age', output=OUTPUT, owners=None, transport_factory=None, permission_guard=None):
    """Operational only when called explicitly. Tests inject disposable fixtures and fake transport."""
    require(callable(permission_guard), 'permission_guard_required')
    permission_guard()
    require((transport is None) != (transport_factory is None), 'one_transport_source_required')
    owners = {0, os.geteuid()} if owners is None else owners
    with offhost.upload_lock(Path(output)):
        permission_guard()
        scan_packages(output, offhost)
        permission_guard()
        require(not any(p.name.startswith(spec['bundle_id'] + '-') for p in Path(output).iterdir()),
                'existing_bundle_package_no_reseal')
        bundle = validate_bundle(spec, owners)
        permission_guard()
        offhost.recovery.verify(bundle)
        with tarfile.open(bundle / 'release.tar.gz', 'r:gz') as archive:
            for member in archive.getmembers():
                require(member.isfile() and member.name in offhost.recovery.RELEASE_PATHS, 'unsafe_release_member')
                data = archive.extractfile(member).read()
                require(b'AGE-SECRET-KEY-' not in data and not (b'-----BEGIN ' in data and b'PRIVATE KEY-----' in data),
                        'private_key_marker_in_release')
        freshness(spec, first_upload=True)
        permission_guard()
        if transport_factory is not None:
            transport = transport_factory()
        permission_guard()
        package = offhost.seal(bundle, output, spec['recipient'], spec['manifest_sha256'], age=age,
                               evidence_files=[spec['qualification_path']])
        permission_guard()
        package, seal, cipher = offhost.upload_package(package)
        require(seal['upload_protocol'] == 2 and seal['configuration_included'] is False
                and seal['evidence_count'] == 1 and seal['recipient_sha256'] == spec['recipient_sha256']
                and seal['snapshot_sha256'] == spec['database_sha256']
                and seal['release_sha256'] == spec['release_sha256'], 'sealed_binding_mismatch')
        permission_guard()
        with offhost.upload_lock(package):
            permission_guard()
            intent = offhost.upload_intent(package, seal, transport, create=True)
            require(intent['ciphertext_status'] == intent['marker_status'] == 'ready'
                    and intent['ciphertext_file_id'] is None and intent['completion_file_id'] is None,
                    'nonfresh_intent_no_retry')
        freshness(spec, first_upload=True)
        permission_guard()
        receipt_hash = offhost.upload(package, transport)
        permission_guard()
        freshness(spec)
        receipt = parse((package / 'upload-receipt.json').read_bytes())
        final = parse((package / 'upload-intent.json').read_bytes())
        require(final['ciphertext_status'] == final['marker_status'] == 'acknowledged'
                and sha(package / 'upload-receipt.json') == receipt_hash, 'final_receipt_mismatch')
        versions = []
        marker_bytes = (json.dumps(final['completion'], sort_keys=True, indent=2) + '\n').encode()
        with cipher.open('rb') as stream:
            cipher_sha1 = hashlib.file_digest(stream, 'sha1').hexdigest()
        expected_versions = [
            (receipt['ciphertext_file_id'], final['object_name'], seal['ciphertext_bytes'], cipher_sha1),
            (receipt['completion_file_id'], final['completion_name'], len(marker_bytes), hashlib.sha1(marker_bytes).hexdigest())
        ]
        for file_id, name, size, checksum in expected_versions:
            info = transport.info(file_id)
            require(info.get('fileId') == file_id and info.get('bucketId') == spec['bucket_id']
                    and info.get('fileName') == name and info.get('action') == 'upload'
                    and info.get('contentLength') == size and info.get('contentSha1') == checksum,
                    'final_version_metadata_mismatch')
            stamp = info.get('uploadTimestamp')
            require(type(stamp) is int and stamp >= 0, 'authoritative_upload_timestamp_required')
            row = {k: info.get(k) for k in ['fileId', 'bucketId', 'fileName', 'contentLength', 'contentSha1', 'uploadTimestamp']}
            row['uploaded_at_utc'] = dt.datetime.fromtimestamp(stamp / 1000, tz=dt.timezone.utc).isoformat()
            versions.append(row)
        validate_bundle(spec, owners)
        result = {'status': 'UPLOAD_READBACK_VERIFIED', 'operation_id': spec['operation_id'],
                  'transport_operation_id': final['operation_id'], 'bundle_id': spec['bundle_id'],
                  'package_path': str(package), 'ciphertext_sha256': seal['ciphertext_sha256'],
                  'ciphertext_bytes': seal['ciphertext_bytes'], 'receipt_sha256': receipt_hash,
                  'completion_sha256': receipt['completion_sha256'], 'versions': versions,
                  'upload_started_at_utc': getattr(transport, 'upload_started_at', None),
                  'completed_at_utc': now().isoformat(), 'independent_restore': 'NOT_PERFORMED'}
        permission_guard()
        offhost.atomic_json(package / 'transport-qualification.json', result)
        result['transport_evidence_sha256'] = sha(package / 'transport-qualification.json')
        return result


MANAGED_SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)


CLEANUP_WAIT_SECONDS = 2.0


class ControllerPermission:
    """Sole writer, owned by controller. Revoke once by C then closing to EOF."""
    def __init__(self, fd):
        self.fd = fd
        self.revoked = False

    def revoke(self, descriptors):
        if self.revoked:
            return []
        self.revoked = True
        fd, self.fd = self.fd, None
        errors = []
        try:
            require(os.write(fd, b'C') == 1, 'permission_revoke_short_write')
        except BrokenPipeError:
            pass  # All readers have gone; no worker can retain this permission.
        except BaseException as error:
            errors.append(type(error).__name__)
        finally:
            descriptors.discard(fd)
            try:
                os.close(fd)
            except BaseException as error:
                errors.append(type(error).__name__)
        return errors


class WorkerPermission:
    """Nonblocking A(active), C(cancel), EOF or malformed => permanently denied.

    A is sent before fork. C is explicit controller cancellation. EOF independently
    revokes authorization, even if cancellation-byte transmission failed.
    """
    def __init__(self, fd):
        require(not os.get_blocking(fd), 'permission_channel_must_be_nonblocking')
        self.fd = fd
        self.active_seen = False
        self.terminal = None

    def deny(self, reason):
        self.terminal = reason
        raise Stop(reason)

    def check(self):
        if self.terminal is not None:
            raise Stop(self.terminal)
        while True:
            try:
                data = os.read(self.fd, 4096)
            except BlockingIOError:
                break
            except OSError:
                self.deny('permission_channel_unreadable')
            if not data:
                self.deny('permission_channel_eof')
            for value in data:
                if not self.active_seen and value == ord('A'):
                    self.active_seen = True
                elif self.active_seen and value == ord('C'):
                    self.deny('controller_cancelled')
                else:
                    self.deny('permission_channel_malformed')
        if not self.active_seen:
            self.deny('permission_not_initialized')


def worker_guard(permission, parent_pid, parent_fd):
    permission.check()
    check_parent(parent_pid, parent_fd)


def startup_permission(gate_fd, permission, parent_pid, parent_fd):
    deadline = time.monotonic() + 10
    while True:
        worker_guard(permission, parent_pid, parent_fd)
        remaining = deadline - time.monotonic()
        require(remaining > 0, 'worker_start_timeout')
        ready, _, _ = select.select([gate_fd, permission.fd, parent_fd], [], [], remaining)
        require(bool(ready), 'worker_start_timeout')
        # Cancellation takes precedence even if the G byte is ready simultaneously.
        worker_guard(permission, parent_pid, parent_fd)
        if gate_fd in ready:
            require(os.read(gate_fd, 1) == b'G', 'controller_start_not_authorized')
            worker_guard(permission, parent_pid, parent_fd)
            return


def wait_worker_bounded(pid):
    deadline = time.monotonic() + CLEANUP_WAIT_SECONDS
    while True:
        try:
            waited, status = os.waitpid(pid, os.WNOHANG)
        except InterruptedError:
            waited = 0
        if waited == pid:
            return status
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise Stop('worker_reap_timeout')
        time.sleep(min(0.01, remaining))


def check_parent(parent_pid, parent_fd):
    require(os.getppid() == parent_pid, 'controller_lost')
    poller = select.poll()
    poller.register(parent_fd, select.POLLIN | select.POLLHUP | select.POLLERR)
    require(not poller.poll(0), 'controller_lost')


def arm_parent_death(parent_pid, parent_fd):
    require(sys.platform.startswith('linux') and hasattr(os, 'pidfd_open'), 'linux_parent_guard_required')
    check_parent(parent_pid, parent_fd)
    libc = ctypes.CDLL(None, use_errno=True)
    libc.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
    libc.prctl.restype = ctypes.c_int
    require(libc.prctl(1, int(signal.SIGKILL), 0, 0, 0) == 0, 'parent_death_setup_failed')
    observed = ctypes.c_int(0)
    require(libc.prctl(2, ctypes.addressof(observed), 0, 0, 0) == 0
            and observed.value == signal.SIGKILL, 'parent_death_verification_failed')
    # Parent may have died before prctl; pidfd plus getppid closes that race.
    check_parent(parent_pid, parent_fd)


def child_transport(spec, key_id, key, parent_pid, parent_fd, permission):
    parent_guard = lambda: worker_guard(permission, parent_pid, parent_fd)
    account = pwd.getpwnam('saaoe')
    parent_guard()
    os.setgroups([])
    os.setgid(account.pw_gid)
    arm_parent_death(parent_pid, parent_fd)
    parent_guard()
    os.setuid(account.pw_uid)
    # Credential changes clear PDEATHSIG. Re-arm before imports, secrets or B2.
    arm_parent_death(parent_pid, parent_fd)
    parent_guard()
    os.umask(0o077)
    os.environ.clear(); os.environ.update(PATH=os.defpath, LANG='C.UTF-8')
    sys.path[:] = ['/usr/local/lib/saaoe', *[p for p in sys.path if p and 'site-packages' not in p]]
    offhost = importlib.import_module('saaoe_offhost')
    parent_guard()
    os.environ['SAAOE_B2_KEY_ID'], os.environ['SAAOE_B2_APPLICATION_KEY'] = key_id, key
    key_id = key = ''
    transports = []
    def authenticate():
        parent_guard()
        transport = transport_class(offhost, spec, parent_guard=parent_guard)()
        transports.append(transport)
        return transport
    try:
        # The output lease and authoritative journal checks precede even auth.
        return transport_package(spec, offhost, transport_factory=authenticate, permission_guard=parent_guard)
    finally:
        os.environ.pop('SAAOE_B2_KEY_ID', None); os.environ.pop('SAAOE_B2_APPLICATION_KEY', None)
        for transport in transports:
            transport.token = ''


def audit_record(log, value):
    data = (json.dumps(value, sort_keys=True) + '\n').encode()
    while data:
        written = log.write(data)
        require(type(written) is int and 0 < written <= len(data), 'audit_short_write')
        data = data[written:]
    log.flush()
    os.fsync(log.fileno())


def open_audit(path):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        return os.fdopen(fd, 'wb', buffering=0)
    except BaseException:
        os.close(fd)
        raise


@contextlib.contextmanager
def controller_signals():
    require(threading.current_thread() is threading.main_thread() and threading.active_count() == 1,
            'single_controller_thread_required')
    previous = {sig: signal.getsignal(sig) for sig in MANAGED_SIGNALS}
    def interrupted(signum, frame):
        raise Stop('controller_interrupted')
    try:
        for sig in MANAGED_SIGNALS:
            signal.signal(sig, interrupted)
        yield
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)


@contextlib.contextmanager
def cleanup_signals_blocked():
    old = signal.pthread_sigmask(signal.SIG_BLOCK, MANAGED_SIGNALS)
    try:
        yield
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, old)


def pipe_write(fd, data):
    while data:
        written = os.write(fd, data)
        require(written > 0, 'pipe_short_write')
        data = data[written:]


def pipe_read(fd, deadline, limit):
    remaining = deadline - time.monotonic()
    require(remaining > 0, 'worker_timeout')
    ready, _, _ = select.select([fd], [], [], remaining)
    require(bool(ready), 'worker_timeout')
    return os.read(fd, limit)


def isolated_child(spec, key_id, key, log_path):
    """Durable audit, lifetime permission, Linux parent death, and bounded reaping.

    Result destination is JSONL: audit_ready, worker_ready, worker_exit/result.
    Termination cannot cancel a request that was already transmitted to B2.
    """
    require(sys.platform.startswith('linux') and hasattr(os, 'pidfd_open') and hasattr(os, 'pipe2'),
            'linux_parent_guard_required')
    require(signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL, 'default_child_reaping_required')
    parent_pid = os.getpid()
    log = None; pid = None; status = None; result = None; failure = None
    descriptors = set(); cleanup_errors = []
    lifetime = None; gate_write = None
    def revoke_requests():
        nonlocal gate_write
        errors = []
        if lifetime is not None:
            errors.extend(lifetime.revoke(descriptors))
        if gate_write is not None:
            fd, gate_write = gate_write, None
            descriptors.discard(fd)
            try:
                os.close(fd)
            except BaseException as error:
                errors.append(type(error).__name__)
        return errors
    with controller_signals():
        try:
            # No fork can occur until the audit file and directory are durable.
            with cleanup_signals_blocked():
                log = open_audit(log_path)
                audit_record(log, {'event': 'audit_ready', 'automatic_retry_authorized': False})
                sync_directory(Path(log_path).parent)
                parent_fd = os.pidfd_open(parent_pid, 0); descriptors.add(parent_fd)
                read_fd, write_fd = os.pipe(); descriptors.update([read_fd, write_fd])
                gate_read, gate_write = os.pipe(); descriptors.update([gate_read, gate_write])
                cancel_read, cancel_write = os.pipe2(os.O_CLOEXEC | os.O_NONBLOCK)
                descriptors.update([cancel_read, cancel_write])
                lifetime = ControllerPermission(cancel_write)
                pipe_write(cancel_write, b'A')
            # Block until the parent has stored the PID. The child must enter
            # its own non-returning try/finally before unmasking any signal.
            pre_fork_mask = signal.pthread_sigmask(signal.SIG_BLOCK, MANAGED_SIGNALS)
            try:
                pid = os.fork()
            except BaseException:
                signal.pthread_sigmask(signal.SIG_SETMASK, pre_fork_mask)
                raise
            if pid == 0:
                # Never return into the controller cleanup/finally after fork.
                code = 1
                try:
                    for sig in MANAGED_SIGNALS:
                        signal.signal(sig, signal.SIG_DFL)
                    signal.pthread_sigmask(signal.SIG_SETMASK, pre_fork_mask)
                    os.close(read_fd); os.close(gate_write)
                    os.close(cancel_write)  # Never retain a worker-side writer or pass it to descendants.
                    os.dup2(write_fd, 1); os.close(write_fd)
                    null = os.open(os.devnull, os.O_WRONLY); os.dup2(null, 2); os.close(null)
                    log.close()
                    arm_parent_death(parent_pid, parent_fd)
                    permission = WorkerPermission(cancel_read)
                    worker_guard(permission, parent_pid, parent_fd)
                    pipe_write(1, b'READY\n')
                    startup_permission(gate_read, permission, parent_pid, parent_fd)
                    os.close(gate_read)
                    worker_guard(permission, parent_pid, parent_fd)
                    payload = child_transport(spec, key_id, key, parent_pid, parent_fd, permission)
                    code = 0
                except BaseException as error:
                    payload = {'status': 'STOP_PRESERVE_EVIDENCE_NO_RETRY', 'error_type': type(error).__name__}
                try:
                    pipe_write(1, (json.dumps(payload, sort_keys=True) + '\n').encode())
                finally:
                    os._exit(code)
            signal.pthread_sigmask(signal.SIG_SETMASK, pre_fork_mask)
            os.close(write_fd); descriptors.remove(write_fd)
            os.close(gate_read); descriptors.remove(gate_read)
            os.close(cancel_read); descriptors.remove(cancel_read)
            key_id = key = ''
            ready = bytearray(); ready_deadline = time.monotonic() + 10
            while not ready.endswith(b'\n'):
                part = pipe_read(read_fd, ready_deadline, 1)
                require(bool(part) and len(ready) < 16, 'worker_ready_handshake_failed')
                ready.extend(part)
            require(bytes(ready) == b'READY\n', 'worker_ready_handshake_failed')
            # Failure here leaves worker behind the closed start barrier.
            audit_record(log, {'event': 'worker_ready', 'pid': pid})
            pipe_write(gate_write, b'G')
            os.close(gate_write); descriptors.remove(gate_write); gate_write = None
            deadline = time.monotonic() + max(0, min(3600,
                (timestamp(spec['backup_started_at_utc']) + dt.timedelta(seconds=3600) - now()).total_seconds()))
            chunks, total = [], 0
            while True:
                data = pipe_read(read_fd, deadline, 65536)
                if not data:
                    break
                total += len(data)
                require(total <= 1024 * 1024, 'child_output_limit')
                chunks.append(data)
            # Store the reaped status before unmasking: cleanup must never signal
            # a PID that has already been reaped and could have been recycled.
            with cleanup_signals_blocked():
                cleanup_errors.extend(revoke_requests())
                status = wait_worker_bounded(pid)
            audit_record(log, {'event': 'worker_exit', 'exit_code': os.waitstatus_to_exitcode(status)})
            payload = parse(b''.join(chunks)) if chunks else {'status': 'WORKER_TERMINATED'}
            audit_record(log, {'event': 'worker_result', 'payload': payload})
            require(os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, 'transport_child_failed_no_retry')
            require(payload.get('status') == 'UPLOAD_READBACK_VERIFIED', 'transport_result_invalid')
            result = payload
        except BaseException as error:
            failure = error
        finally:
            key_id = key = ''
            # Block controller termination signals while killing/reaping/closing.
            # SIGKILL cannot run cleanup; the child's PDEATHSIG covers that case.
            with cleanup_signals_blocked():
                # Revoke permission and release the startup barrier BEFORE kill/wait/close.
                cleanup_errors.extend(revoke_requests())
                if pid is not None and pid > 0 and status is None:
                    try:
                        os.kill(pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    except BaseException as error:
                        cleanup_errors.append(type(error).__name__)
                    try:
                        status = wait_worker_bounded(pid)
                    except BaseException as error:
                        cleanup_errors.append(type(error).__name__)
                for fd in descriptors:
                    try:
                        os.close(fd)
                    except BaseException as error:
                        cleanup_errors.append(type(error).__name__)
                if log is not None:
                    try:
                        log.close()
                    except BaseException as error:
                        cleanup_errors.append(type(error).__name__)
        if cleanup_errors:
            raise Stop('controller_cleanup_failed') from failure
        if failure is not None:
            raise failure
        return result


def hidden_credentials(spec):
    with warnings.catch_warnings():
        warnings.simplefilter('error', getpass.GetPassWarning)
        try:
            with open('/dev/tty', 'w') as terminal:
                require(os.isatty(terminal.fileno()), 'hidden_terminal_required')
                key_id = getpass.getpass('Restricted UPLOADER key ID: ', stream=terminal)
                key = getpass.getpass('Restricted UPLOADER application key: ', stream=terminal)
        except getpass.GetPassWarning:
            raise Stop('credential_echo_control_unavailable') from None
    require(key_id and key and hashlib.sha256(key_id.encode()).hexdigest() == spec['uploader_key_id_sha256'],
            'uploader_identity_mismatch')
    return key_id, key


def prompted_child(spec, log_path):
    key_id = key = ''
    try:
        key_id, key = hidden_credentials(spec)
        freshness(spec, first_upload=True)
        return isolated_child(spec, key_id, key, log_path)
    finally:
        key_id = key = ''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--execute', action='store_true')
    parser.add_argument('--spec', type=Path)
    parser.add_argument('--spec-sha256')
    args = parser.parse_args()
    if not args.execute:
        parser.print_help()
        return
    require(os.geteuid() == 0 and socket.gethostname() == 'racknerd-f79a40a', 'root_on_expected_vps_required')
    os.umask(0o077)
    require(args.spec is not None and re.fullmatch(r'[a-f0-9]{64}', args.spec_sha256 or ''), 'approved_spec_hash_required')
    spec_path = private_file(args.spec, {0}, args.spec_sha256, limit=65536)
    spec = validate_spec(parse(spec_path.read_bytes()))
    verify_helpers(spec); live_binding(spec); before = service_state()
    freshness(spec, first_upload=True)
    private_file(spec['recipient_path'], {0, pwd.getpwnam('atlas').pw_uid})
    require(RECIPIENT_PATH.read_text().strip() == spec['recipient'], 'recipient_file_mismatch')
    validate_bundle(spec, {pwd.getpwnam('saaoe').pw_uid})
    output_info = no_links(OUTPUT).stat()
    owner = pwd.getpwnam('saaoe')
    require(output_info.st_uid == owner.pw_uid and output_info.st_gid == owner.pw_gid
            and stat.S_IMODE(output_info.st_mode) == 0o700, 'private_output_root_required')
    # Authoritative package validation runs as saaoe, under lock, before any B2 request.
    no_links(ATTEMPTS)
    require(ATTEMPTS.stat().st_uid == 0 and stat.S_IMODE(ATTEMPTS.stat().st_mode) == 0o700, 'private_attempt_root_required')
    protected = [OUTPUT / LEGACY_ID, SNAPSHOTS / '20261010T010740Z-a79bb5cc',
                 SNAPSHOTS / '20261107T011110Z-d16792fa', Path('/home/atlas/sysethic-first-upload-q6fTjYoW.log'),
                 Path('/usr/local/lib/saaoe/manual-qualification/20261108'), *list(ATTEMPTS.iterdir())]
    baseline = preservation_fingerprint(protected)
    attempt = guard_attempt(spec['attempt_directory'], args.spec_sha256)
    durable_json(attempt / 'approved-spec.json', spec)
    key_id = key = ''
    result = None
    try:
        result = prompted_child(spec, attempt / 'transport-result.json')
        freshness(spec)
        result.update(spec_sha256=args.spec_sha256, candidate_sha256=sha(Path(__file__)),
                      backup_started_at_utc=spec['backup_started_at_utc'])
    except BaseException as error:
        durable_json(attempt / 'failure.json', {'status': 'STOP_PRESERVE_EVIDENCE_NO_RETRY',
                                             'error_type': type(error).__name__, 'utc': now().isoformat()})
        raise
    finally:
        key_id = key = ''
        verify_helpers(spec); live_binding(spec)
        unchanged = preservation_fingerprint(protected) == baseline
        healthy = service_state() == before
        durable_json(attempt / 'preservation.json', {'existing_evidence_unchanged': unchanged, 'service_unchanged': healthy,
                     'checked_at_utc': now().isoformat(), 'automatic_retry_authorized': False})
        require(unchanged and healthy, 'preservation_or_service_check_failed')
    durable_json(attempt / 'acceptance.json', result)
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    try:
        main()
    except BaseException as error:
        if isinstance(error, SystemExit):
            raise
        print(json.dumps({'status': 'STOP_PRESERVE_EVIDENCE_NO_RETRY', 'error_type': type(error).__name__}))
        raise SystemExit(1)
