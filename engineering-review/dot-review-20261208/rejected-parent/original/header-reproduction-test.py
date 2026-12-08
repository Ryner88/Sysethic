"""Synthetic structure tests against immutable, hash-matched reader. No repairs."""
import collections,email.parser,email.policy,hashlib,importlib.util,json,os,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
P=Path('/tmp/sysethic-inventory-repair-r1-20261115/components/inventory_reader.py')
assert hashlib.sha256(P.read_bytes()).hexdigest()=='de0b60375acc5d759c1fd07b5ed4eb3b0faafa6e41d3c5fac3ea23a9f730b4fc'
spec=importlib.util.spec_from_file_location('pinned_metadata_reader',P);reader=importlib.util.module_from_spec(spec);spec.loader.exec_module(reader)
def folded(physical):
 assert physical>=4
 return ('Metadata-Version: 2.1\nName: Synthetic-Package\nVersion: 1.0\nLicense: synthetic\n'+' continuation\n'*(physical-4)+'\nSynthetic body only\n').encode()
def repeated(physical):
 return ('Metadata-Version: 2.1\nName: Synthetic-Package\nVersion: 1.0\n'+'Classifier: Synthetic :: Classifier\n'*(physical-3)+'\nSynthetic body only\n').encode()
class HeaderStructureTests(unittest.TestCase):
 def test_exact_512_physical_boundary(self):self.assertEqual(reader.parse_distribution(folded(512)),('Synthetic-Package','1.0'))
 def test_513_physical_rejected(self):
  with self.assertRaisesRegex(reader.InventoryError,'metadata_header_count'):reader.parse_distribution(folded(513))
 def test_logical_four_headers_valid_email_but_over_local_budget(self):
  raw=folded(700);message=email.parser.HeaderParser(policy=email.policy.compat32).parsestr(raw.decode(),headersonly=True)
  self.assertEqual(len(list(message.raw_items())),4);self.assertEqual(message.defects,[]);self.assertEqual(message['Name'],'Synthetic-Package')
  with self.assertRaisesRegex(reader.InventoryError,'metadata_header_count'):reader.parse_distribution(raw)
 def test_repeated_fields_512_boundary(self):self.assertEqual(reader.parse_distribution(repeated(512)),('Synthetic-Package','1.0'))
 def test_repeated_fields_513_rejected(self):
  with self.assertRaisesRegex(reader.InventoryError,'metadata_header_count'):reader.parse_distribution(repeated(513))
 def test_duplicate_identity_rejected_below_limit(self):
  with self.assertRaisesRegex(reader.InventoryError,'missing_or_duplicate_identity_header'):reader.parse_distribution(b'Metadata-Version: 2.1\nName: A\nName: B\nVersion: 1.0\n\n')
 def test_malformed_header_rejected(self):
  with self.assertRaisesRegex(reader.InventoryError,'metadata_parse_defect'):reader.parse_distribution(b'Metadata-Version: 2.1\nName: A\nVersion: 1.0\nnot a field\n\n')
 def test_orphan_continuation_rejected(self):
  with self.assertRaisesRegex(reader.InventoryError,'metadata_parse_defect'):reader.parse_distribution(b' orphan continuation\nName: A\nVersion: 1.0\n\n')
 def test_body_does_not_count_as_headers(self):
  raw=b'Metadata-Version: 2.1\nName: A\nVersion: 1.0\n\n'+b'body\n'*1000
  self.assertEqual(reader.parse_distribution(raw),('A','1.0'))
 def test_metadata_size_still_bounded(self):
  with self.assertRaisesRegex(reader.InventoryError,'metadata_size'):reader.parse_distribution(b'x'*(reader.MAX_FILE+1))
 def test_line_count_still_bounded(self):
  with self.assertRaisesRegex(reader.InventoryError,'metadata_line_count'):reader.parse_distribution(b'\n'*(reader.MAX_LINES+1))
 def test_line_length_still_bounded(self):
  with self.assertRaisesRegex(reader.InventoryError,'metadata_line_length'):reader.parse_distribution(b'Name: '+b'x'*(reader.MAX_LINE+1)+b'\nVersion: 1\n\n')
 def test_distribution_count_still_bounded(self):
  with tempfile.TemporaryDirectory(prefix='sysethic-header-synthetic-') as tmp:
   root=Path(tmp)
   for i in range(2):
    d=root/(str(i)+'.dist-info');d.mkdir(mode=0o700);p=d/'METADATA';p.write_text('Metadata-Version: 2.1\nName: P'+str(i)+'\nVersion: 1\n\n');p.chmod(0o600)
   with patch.object(reader,'MAX_RECORDS',1):
    with self.assertRaisesRegex(reader.InventoryError,'distribution_count_exceeded'):reader.read_inventory(str(root),uid=os.geteuid(),gid=os.getegid(),python_version='3.12.3')
 def test_no_code_execution_or_application_import(self):
  before=set(sys.modules);raw=folded(10)+b'import definitely_not_a_real_application_package\n'
  self.assertEqual(reader.parse_distribution(raw),('Synthetic-Package','1.0'));self.assertEqual(set(sys.modules),before);self.assertNotIn('site',sys.modules)
 def check_observed_shape(self,name,version,fields,continuations,physical,total,repeated_extra):
  lines=[]
  for field in fields:
   value={'Metadata-Version':'2.1','Name':name,'Version':version,'Requires-Python':'>=3.10','Description-Content-Type':'text/plain','Classifier':'Programming Language :: Python','Project-URL':'Review, https://example.invalid/review','Requires-Dist':'synthetic-dependency>=1','Provides-Extra':'synthetic-extra'}.get(field,'Synthetic value')
   lines.append(field+': '+value)
   if field=='License':lines.extend([' synthetic license continuation']*continuations)
  self.assertEqual(len(lines),physical)
  body=['Synthetic body']*(total-physical-1);raw=('\n'.join(lines)+'\n\n'+'\n'.join(body)+'\n').encode()
  self.assertEqual(len(raw.decode().splitlines()),total)
  message=email.parser.HeaderParser(policy=email.policy.compat32).parsestr(raw.decode(),headersonly=True)
  self.assertEqual(len(list(message.raw_items())),len(fields));self.assertEqual(message.defects,[])
  counts=collections.Counter(k.lower() for k,v in message.raw_items());self.assertEqual(sum(n-1 for n in counts.values() if n>1),repeated_extra)
  self.assertTrue(lines[512].startswith(' '));self.assertLess(len(fields),reader.MAX_HEADERS)
  with self.assertRaisesRegex(reader.InventoryError,'metadata_header_count'):reader.parse_distribution(raw)
 def test_observed_numpy_license_structure(self):
  fields=['Metadata-Version','Name','Version','Summary','Author','Maintainer-Email','License']+['Classifier']*20+['Project-URL']*6+['Requires-Python','Description-Content-Type']
  self.check_observed_shape('numpy','2.3.2',fields,971,1006,1093,24)
 def test_observed_pandas_license_structure(self):
  fields=['Metadata-Version','Name','Version','Summary','Author-Email','License']+['Classifier']*15+['Project-URL']*3+['Requires-Python']+['Requires-Dist']*85+['Provides-Extra']*23+['Description-Content-Type']
  self.check_observed_shape('pandas','2.3.1',fields,1249,1383,1573,122)
 def test_exception_carries_no_distribution_context(self):
  with self.assertRaises(reader.InventoryError) as caught:reader.parse_distribution(folded(513))
  self.assertEqual(caught.exception.args,('metadata_header_count',));self.assertEqual(caught.exception.__dict__,{})
if __name__=='__main__':
 def deny(event,args):
  if event in {'socket.connect','socket.getaddrinfo','subprocess.Popen'}:raise AssertionError('network/process launch prohibited')
 sys.addaudithook(deny);unittest.main(verbosity=2)
