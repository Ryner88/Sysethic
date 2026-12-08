"""Pure admission calculations; no filesystem changes or authority creation."""
import workflow_common as w

def capacity(*,database_bytes,wal_bytes,release_member_bytes,available_bytes,total_filesystem_bytes,available_inodes):
 values=(database_bytes,wal_bytes,release_member_bytes,available_bytes,total_filesystem_bytes,available_inodes);w.require(all(type(n) is int and n>=0 for n in values),'capacity_measurement_types')
 reserve=max(1024**3,(total_filesystem_bytes+9)//10)
 # Existing 16x source +64MiB allowance, plus the newly retained verification
 # copy and bounded manifest/qualification/specification/journal overhead.
 release_bound=(release_member_bytes+4096*36)*101//100+65536
 bundle_bound=database_bytes+wal_bytes+release_bound+256*1024
 verification_copy=bundle_bound
 working=16*(database_bytes+wal_bytes)+64*1024**2+verification_copy+4*1024**2
 required=reserve+working;content_required=48*bundle_bound
 return {'available_bytes':available_bytes,'reserve_bytes':reserve,'maximum_working_allocation_bytes':working,'verification_copy_bytes':verification_copy,'required_available_bytes':required,'capacity_deficit_bytes':max(0,required-available_bytes),'capacity_margin_bytes':available_bytes-required,'inode_margin':available_inodes-1152,'completion_content_admission_bytes':content_required,'completion_content_limit_bytes':256*1024**2,'storage_pass':available_bytes>=required and available_inodes>=1152,'content_budget_pass':content_required<=256*1024**2,'restore_storage_included':False}

def release_allowlist(raw,expected_sha256):
 """Bounded literal/set-comprehension interpretation; never eval/exec helper."""
 import ast,hashlib
 w.require(type(raw) is bytes and len(raw)<=65536 and hashlib.sha256(raw).hexdigest()==expected_sha256,'release_allowlist_source_pin');tree=ast.parse(raw);nodes=[n.value for n in tree.body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='RELEASE_PATHS' for t in n.targets)];w.require(len(nodes)==1,'release_allowlist_assignment')
 def literal(node,env):
  if isinstance(node,ast.Constant) and type(node.value) is str:w.require(len(node.value)<=8192,'release_literal_size');return node.value
  if isinstance(node,ast.Name) and node.id in env:return env[node.id]
  if isinstance(node,ast.Set):return {literal(x,env) for x in node.elts}
  if isinstance(node,ast.BinOp) and isinstance(node.op,ast.BitOr):return literal(node.left,env)|literal(node.right,env)
  if isinstance(node,ast.BinOp) and isinstance(node.op,ast.Add):return literal(node.left,env)+literal(node.right,env)
  if isinstance(node,ast.Call) and isinstance(node.func,ast.Attribute) and node.func.attr=='split' and not node.args and not node.keywords:
   value=literal(node.func.value,env);w.require(type(value) is str,'release_split_literal');result=value.split();w.require(len(result)<=256,'release_template_count');return result
  if isinstance(node,ast.SetComp) and len(node.generators)==1:
   g=node.generators[0];w.require(isinstance(g.target,ast.Name) and not g.ifs and not g.is_async,'release_comprehension');values=literal(g.iter,env);w.require(type(values) in (list,tuple,set) and len(values)<=256,'release_iteration_bound');return {literal(node.elt,dict(env,**{g.target.id:v})) for v in values}
  raise w.Stop('release_allowlist_ast')
 result=literal(nodes[0],{});w.require(type(result) is set and len(result)<=256 and all(type(s) is str and 0<len(s)<=256 and not s.startswith('/') and all(part not in ('','.','..') for part in s.split('/')) for s in result),'release_allowlist_paths');return result
