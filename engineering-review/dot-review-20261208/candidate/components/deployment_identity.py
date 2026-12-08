"""Independently configured deployment directory identity, never caller input.
Production values come from the authenticated deployment-trust diagnostic.
A changed directory requires separately reviewed configuration, not rediscovery.
Synthetic tests patch this immutable profile and their attestation schema together.
"""
from dataclasses import dataclass
import os,stat
import attestation_core as c
@dataclass(frozen=True)
class Location:
 path:str
 device:int
 inode:int
 uid:int
 gid:int
 mode:int
 parents:tuple=()
 def declared(self,path):
  c.require(type(path) is str and path==self.path and path.startswith('/') and os.path.normpath(path)==path and not path.startswith('//'),'deployment_location_not_approved')
 def requested(self,path,document):
  self.declared(document['deployment']['root']);c.require(type(path) is str and path==document['deployment']['root'],'deployment_root_authorization_mismatch')
 def descriptor(self,fd,budget):
  budget.st();s=os.fstat(fd)
  c.require(stat.S_ISDIR(s.st_mode) and (s.st_dev,s.st_ino,s.st_uid,s.st_gid,stat.S_IMODE(s.st_mode))==(self.device,self.inode,self.uid,self.gid,self.mode),'deployment_directory_identity_mismatch')
 def lineage(self,chain,budget):
  c.require(len(chain)-1==len(self.parents),'deployment_parent_profile')
  for entry,expected in zip(chain[:-1],self.parents):
   budget.st();s=os.fstat(entry[2]);c.require(stat.S_ISDIR(s.st_mode) and (s.st_dev,s.st_ino,s.st_uid,s.st_gid,stat.S_IMODE(s.st_mode))==expected,'deployment_parent_identity_mismatch')
  self.descriptor(chain[-1][2],budget)
 def inspect(self,budget):
  chain=c.open_root(self.path,budget)
  try:self.lineage(chain,budget);c.check_lineage(chain,budget)
  finally:
   for _,_,fd,_ in reversed(chain):budget.close(fd)
APPROVED_LOCATION=Location('/opt/saaoe',64770,34602,996,987,0o750,((64770,2,0,0,0o755),(64770,16385,0,0,0o755)))
