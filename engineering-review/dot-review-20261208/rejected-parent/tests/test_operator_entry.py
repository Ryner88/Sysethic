"""Acceptance/bootstrap parsing only. No approvals or privileged staging created."""
import sys,pathlib,importlib.util,unittest,json,datetime
from unittest.mock import patch
P=pathlib.Path(__file__).resolve().parents[1];spec=importlib.util.spec_from_file_location('gate1_operator_under_test',P/'operator_entry.py');entry=importlib.util.module_from_spec(spec);spec.loader.exec_module(entry)
class Entry(unittest.TestCase):
 def setUp(self):
  now=datetime.datetime.now(datetime.timezone.utc).isoformat();self.review={'format':'sysethic-independent-implementation-acceptance-v1','decision':'APPROVE_GATE_READINESS_R2','candidate_manifest_sha256':'a'*64,'review_evidence_sha256':'b'*64,'reviewer_id':'SYNTHETIC_REVIEWER','approved_at_utc':now};self.runtime={'format':'sysethic-independent-runtime-acceptance-v1','decision':'ACCEPT_GATE_READINESS_R2_SANDBOX','candidate_manifest_sha256':'a'*64,'rehearsal_evidence_sha256':'c'*64,'reviewer_id':'SYNTHETIC_REVIEWER','accepted_at_utc':now}
 def approve(self):
  with patch.object(entry,'read',side_effect=[json.dumps(self.review).encode(),json.dumps(self.runtime).encode()]):return entry.approvals()
 def test_exact_synthetic_acceptances(self):self.assertEqual(self.approve(),'a'*64)
 def test_no_review_no_authority(self):
  self.review['decision']='PENDING'
  with self.assertRaises(entry.Reject):self.approve()
 def test_no_runtime_acceptance(self):
  self.runtime['decision']='PENDING'
  with self.assertRaises(entry.Reject):self.approve()
 def test_different_candidate(self):
  self.runtime['candidate_manifest_sha256']='f'*64
  with self.assertRaises(entry.Reject):self.approve()
 def test_missing_independent_evidence(self):
  del self.review['review_evidence_sha256']
  with self.assertRaises(entry.Reject):self.approve()
 def test_invalid_reviewer(self):
  self.review['reviewer_id']=''
  with self.assertRaises(entry.Reject):self.approve()
 def test_future_acceptance_not_valid(self):
  self.review['approved_at_utc']=(datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(days=1)).isoformat()
  with self.assertRaises(entry.Reject):self.approve()
 def test_duplicate_json_fields_rejected(self):
  with self.assertRaises(entry.Reject):entry.parse(b'{"decision":"PENDING","decision":"APPROVED"}')
 def test_oversized_acceptance_rejected(self):
  with self.assertRaises(entry.Reject):entry.parse(b' '*(4*1024*1024+1))
 def test_nonroot_main_cannot_reach_source_observation(self):
  with patch.object(entry.os,'geteuid',return_value=996),patch.object(entry,'approvals') as approval:
   with self.assertRaises(entry.Reject):entry.main()
   approval.assert_not_called()
if __name__=='__main__':unittest.main(verbosity=2)
