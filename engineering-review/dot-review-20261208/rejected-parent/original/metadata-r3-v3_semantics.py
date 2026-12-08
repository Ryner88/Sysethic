"""Pure validators extracted unchanged from approved v3; no operational entry point."""
import datetime as dt
import hashlib,json,os,re,stat
from pathlib import Path
PREFIX,KEY_PREFIX="production/backups/","production/"

OFFHOST_SHA = 'bfb291db766af78ac84295cf5cb09f795d13468658c2eef230da52db26fb961a'

RECOVERY_SHA = '78af78eaadbbe22fbb57d106c69492af66b3026b588c7913e30ba3306b001ae7'

SNAPSHOTS = Path('/var/lib/saaoe-backups')

ATTEMPTS = Path('/var/lib/saaoe-helper-rollbacks')

RECIPIENT_PATH = Path('/home/atlas/sysethic-recipient.txt')

RECIPIENT = 'age174rgvmlh02qhmhp03043nc7dmcqkt524kjktx94l0lq2mf77gpgsjvf4pu'

BUCKET = '8e1fa189581d278ca2150e1b'

BUCKET_NAME = 'sysethic-recovery'

COMMIT = 'a9e4ed59ae91d9964e5a5d1d7f8a2c44536222cb'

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
