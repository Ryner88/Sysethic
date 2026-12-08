"""Linux descriptor-only directory creation; no privileged pathname metadata writes.

Root-controlled parents are mandatory for creation/acquisition. FD walks reject
symlinks and mount-ID transitions (including same-device bind mounts). The
/private/ staging parent, not an unpredictable name, is the security boundary.
"""
import ctypes,os,stat
from pathlib import Path
import workflow_common as w
AUTH_UID=0
AUTH_GID=0
FLAGS=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC

def identity(info):return info.st_dev,info.st_ino

def mount_id(fd):
    # Linux fdinfo is kernel-produced; missing support fails closed.
    values=[line.split(':',1)[1].strip() for line in Path('/proc/self/fdinfo/'+str(fd)).read_text().splitlines() if line.startswith('mnt_id:')]
    w.require(len(values)==1 and values[0].isdigit(),'mount_identity_unavailable');return values[0]

def same_entry(parent,name,fd):
    entry=os.stat(name,dir_fd=parent,follow_symlinks=False);opened=os.fstat(fd)
    w.require(stat.S_ISDIR(entry.st_mode) and identity(entry)==identity(opened) and entry.st_dev==os.fstat(parent).st_dev and mount_id(fd)==mount_id(parent),'directory_substitution_or_mount')

def open_directory(path):
    path=w.canonical(path);w.require(not str(path).startswith('//'),'path_alias')
    fd=os.open('/',FLAGS)
    try:
        for part in path.parts[1:]:
            child=os.open(part,FLAGS,dir_fd=fd)
            try:same_entry(fd,part,child)
            except BaseException:os.close(child);raise
            os.close(fd);fd=child
        return fd
    except BaseException:os.close(fd);raise

def trusted_parent(fd):
    s=os.fstat(fd)
    w.require(stat.S_ISDIR(s.st_mode) and (s.st_uid,s.st_gid)==(AUTH_UID,AUTH_GID) and not stat.S_IMODE(s.st_mode)&0o022,'root_controlled_parent_required')

def validate(fd,uid,gid,mode):
    s=os.fstat(fd);w.require(stat.S_ISDIR(s.st_mode) and (s.st_uid,s.st_gid)==(uid,gid) and stat.S_IMODE(s.st_mode)==mode,'directory_owner_group_mode')

def create(parent,name,uid,gid,mode=0o700,hook=lambda stage:None):
    """Exclusive creation only under a non-actor-writable root-controlled FD.

No attacker may rename in the parent. Record identity before acquisition, reject
pre-open replacement and recheck before any fchown/fchmod. Retain failures; never
repair an existing entry. Hooks exist only for isolated race injection.
"""
    w.require(isinstance(name,str) and name not in {'','.', '..'} and '/' not in name,'single_component_required');trusted_parent(parent)
    fd=None
    try:
        os.mkdir(name,0o700,dir_fd=parent)
        created=os.stat(name,dir_fd=parent,follow_symlinks=False)
        w.require(stat.S_ISDIR(created.st_mode) and (created.st_uid,created.st_gid)==(AUTH_UID,AUTH_GID) and stat.S_IMODE(created.st_mode)==0o700 and created.st_dev==os.fstat(parent).st_dev,'new_directory_identity')
        hook('created_before_open')
        fd=os.open(name,FLAGS,dir_fd=parent)
        w.require(identity(os.fstat(fd))==identity(created),'created_directory_replaced');same_entry(parent,name,fd);validate(fd,AUTH_UID,AUTH_GID,0o700)
        w.require(not os.listdir(fd),'new_directory_not_empty');trusted_parent(parent)
        hook('opened_before_metadata');same_entry(parent,name,fd)
        os.fchown(fd,uid,gid);os.fchmod(fd,mode);os.fsync(fd);os.fsync(parent)
        same_entry(parent,name,fd);validate(fd,uid,gid,mode)
        answer=fd;fd=None;return answer
    finally:
        if fd is not None:os.close(fd)

def ensure(path,uid,gid,mode=0o700,hook=lambda stage:None):
    path=w.canonical(path);parent=open_directory(path.parent);fd=None
    try:
        trusted_parent(parent)
        try:fd=os.open(path.name,FLAGS,dir_fd=parent)
        except FileNotFoundError:fd=create(parent,path.name,uid,gid,mode,hook)
        validate(fd,uid,gid,mode);same_entry(parent,path.name,fd)
        # Parent is immutable to the actor; ensure its path still names this FD.
        other=open_directory(path.parent)
        try:w.require(identity(os.fstat(other))==identity(os.fstat(parent)),'root_parent_replaced')
        finally:os.close(other)
    finally:
        if fd is not None:os.close(fd)
        os.close(parent)

def rename_noreplace(source_fd,name,destination_fd,destination_name):
    w.require(os.fstat(source_fd).st_dev==os.fstat(destination_fd).st_dev and mount_id(source_fd)==mount_id(destination_fd),'same_mount_required')
    w.require(all(isinstance(n,str) and n not in {'','.', '..'} and '/' not in n for n in [name,destination_name]),'single_component_required')
    call=getattr(ctypes.CDLL(None,use_errno=True),'renameat2',None);w.require(call is not None,'rename_noreplace_unavailable')
    call.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint];call.restype=ctypes.c_int
    if call(source_fd,os.fsencode(name),destination_fd,os.fsencode(destination_name),1):
        error=ctypes.get_errno()
        if error==17:raise FileExistsError(error,'destination occupied')
        raise w.Stop('exclusive_rename_failed_'+str(error))
    os.fsync(destination_fd);os.fsync(source_fd)
