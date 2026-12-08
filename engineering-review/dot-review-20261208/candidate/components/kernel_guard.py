"""Fail closed on an initial same-UID tracing window; never changes sysctls."""
import os,stat
import attestation_core as c
PATH='/proc/sys/kernel/yama/ptrace_scope'
def require_ptrace_protection(budget):
 budget.charge('metadata',1024);fd=budget.open(PATH,c.F)
 try:
  info=os.fstat(fd);c.require(stat.S_ISREG(info.st_mode) and info.st_uid==0 and not info.st_mode&0o022,'ptrace_policy_metadata');raw=os.read(fd,17);c.require(len(raw)<=16 and raw.strip() in {b'1',b'2',b'3'},'ptrace_policy_required');return int(raw.strip())
 finally:budget.close(fd)
