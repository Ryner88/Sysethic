"""Exact separately approved data-only policy; never changes Git reference rows."""
import attestation_core as c
POLICY_SHA256='da0a8845b99b08e97c4bcd4439c08d071fe83172943e340594dbec78e457f536'
LINKS={'venv/lib64':'lib'}
def for_authenticated_document(document):
 # The caller must already have authenticated the full attestation/grant.
 if document['policy']['untracked_namespace_policy_sha256']!=POLICY_SHA256:return None
 c.require(document['deployment']['root']=='/opt/saaoe','data_policy_deployment_root')
 c.require(not any(r['path']=='venv/lib64' or r['path'].startswith('venv/lib64/') for r in document['records']),'data_policy_tracked_overlap')
 return dict(LINKS)
