"""Offline by default. Future dispatch requires root staging and two hash anchors."""
import argparse,hashlib,json,os,stat,sys
from pathlib import Path
ROOT=Path('/usr/local/lib/saaoe/manual-qualification/coordinated-workflow-metadata-r4-20261117')
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dispatch-authorized',type=Path)
    parser.add_argument('--authorization-sha256')
    parser.add_argument('--package-sha256')
    args=parser.parse_args()
    if args.dispatch_authorized is None:parser.print_help();return
    raise RuntimeError('r4_deployment_authority_not_qualified_no_dispatch')
    if not (sys.flags.isolated and sys.flags.no_site and os.geteuid()==os.getegid()==0):raise RuntimeError('isolated_root_interpreter_required')
    if Path(__file__).resolve().parent!=ROOT/'components':raise RuntimeError('approved_staging_location_required')
    manifest=ROOT/'SHA256SUMS'
    if hashlib.sha256(manifest.read_bytes()).hexdigest()!=args.package_sha256:raise RuntimeError('approved_package_hash_required')
    expected={}
    for line in manifest.read_text().splitlines():
        value,name=line.split('  ',1);relative=Path(name)
        if relative.is_absolute() or '..' in relative.parts or name in expected:raise RuntimeError('invalid_manifest')
        expected[name]=value
    for p in [ROOT,*ROOT.rglob('*')]:
        info=p.lstat()
        if not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)) or p.is_symlink() or info.st_uid!=0 or info.st_gid!=0 or stat.S_IMODE(info.st_mode)!=(0o700 if p.is_dir() else 0o600):raise RuntimeError('staging_metadata_changed')
        if p.is_file() and p!=manifest:
            if expected.get(str(p.relative_to(ROOT)))!=hashlib.sha256(p.read_bytes()).hexdigest():raise RuntimeError('staged_source_changed')
    if {str(p.relative_to(ROOT)) for p in ROOT.rglob('*') if p.is_file()}!=set(expected)|{'SHA256SUMS'}:raise RuntimeError('staging_inventory_changed')
    sys.path.insert(0,str(ROOT/'components'))
    import privileged_dispatcher
    result=privileged_dispatcher.dispatch(args.dispatch_authorized,args.authorization_sha256)
    print(json.dumps(result,sort_keys=True))
if __name__=='__main__':
    try:main()
    except BaseException as error:
        if isinstance(error,SystemExit):raise
        print(json.dumps({'status':'HOLD','error_type':type(error).__name__,'automatic_retry_authorized':False}));raise SystemExit(1)
