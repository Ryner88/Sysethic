"""Logical/physical/folded-field budgets; synthetic text only."""
import hashlib,json,sys,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'components'))
import inventory_reader as reader

def emit(fields,folds=0,name='Synthetic-Package',version='1.0'):
 lines=[]
 for field in fields:
  value={'Metadata-Version':'2.1','Name':name,'Version':version,'Classifier':'Programming Language :: Python','Project-URL':'Review, https://example.invalid/review','Requires-Dist':'synthetic>=1','Provides-Extra':'synthetic'}.get(field,'synthetic')
  lines.append(field+': '+value)
  if field=='License':lines.extend([' synthetic continuation']*folds)
 return ('\n'.join(lines)+'\n\nSynthetic body\n').encode()
def folded(continuations,logical=4):return emit(['Metadata-Version','Name','Version','License']+['Classifier']*(logical-4),continuations)
class HeaderPolicyTests(unittest.TestCase):
 def good(self,raw):self.assertEqual(reader.parse_distribution(raw),('Synthetic-Package','1.0'))
 def rejected(self,raw,code):
  with self.assertRaisesRegex(reader.InventoryError,code):reader.parse_distribution(raw)
 def test_exact_512_logical_headers(self):self.good(emit(['Metadata-Version','Name','Version']+['Classifier']*509))
 def test_513_logical_headers(self):self.rejected(emit(['Metadata-Version','Name','Version']+['Classifier']*510),'metadata_header_count')
 def test_513_physical_four_logical_is_now_valid(self):self.good(folded(509))
 def test_700_physical_four_logical_is_now_valid(self):self.good(folded(696))
 def test_exact_continuation_budget(self):self.good(folded(reader.MAX_CONTINUATIONS))
 def test_continuation_budget_exceeded(self):self.rejected(folded(reader.MAX_CONTINUATIONS+1),'metadata_continuation_count')
 def test_exact_physical_header_budget(self):
  raw=folded(reader.MAX_PHYSICAL_HEADERS-512,logical=512);self.good(raw);self.assertEqual(reader.header_accounting(raw.decode().splitlines())['physical_header_lines'],2048)
 def test_physical_header_budget_exceeded_with_other_counts_valid(self):self.rejected(folded(reader.MAX_PHYSICAL_HEADERS-512+1,logical=512),'metadata_physical_header_count')
 def field(self,n):
  lines=['License: x'];remaining=n-len((lines[0]+'\n').encode())
  while remaining:
   size=min(8192,remaining);self.assertGreaterEqual(size,2);lines.append(' '+'x'*(size-2));remaining-=size
  return ('Metadata-Version: 2.1\nName: Synthetic-Package\nVersion: 1.0\n'+'\n'.join(lines)+'\n\n').encode()
 def test_exact_folded_field_byte_budget(self):self.good(self.field(reader.MAX_FIELD_BYTES))
 def test_folded_field_byte_budget_exceeded(self):self.rejected(self.field(reader.MAX_FIELD_BYTES+1),'metadata_folded_field_size')
 def test_overlong_physical_line(self):self.rejected(b'Name: '+b'x'*(reader.MAX_LINE+1)+b'\nVersion: 1\n\n','metadata_line_length')
 def test_orphan_continuation(self):self.rejected(b' orphan\nName: X\nVersion: 1\n\n','metadata_parse_defect')
 def test_missing_colon_continuation(self):self.rejected(b'Name: X\nVersion: 1\nnot a header\n\n','metadata_parse_defect')
 def test_duplicate_name_is_still_rejected(self):self.rejected(b'Name: X\nname: Y\nVersion: 1\n\n','missing_or_duplicate_identity_header')
 def test_duplicate_version_is_still_rejected(self):self.rejected(b'Name: X\nVersion: 1\nVersion: 2\n\n','missing_or_duplicate_identity_header')
 def test_permitted_repeated_fields_count_logically(self):
  raw=emit(['Metadata-Version','Name','Version']+['Classifier']*20+['Requires-Dist']*85+['Provides-Extra']*23);self.good(raw);stats=reader.header_accounting(raw.decode().splitlines());self.assertEqual(stats['logical_fields'],131);self.assertEqual(stats['repeated_occurrences'],125)
 def test_newline_body_still_not_counted_as_header(self):self.good(emit(['Metadata-Version','Name','Version'])+b'body\n'*3000)
 def test_total_line_limit_unchanged(self):self.rejected(b'\n'*(reader.MAX_LINES+1),'metadata_line_count')
 def test_file_byte_limit_unchanged(self):self.rejected(b'x'*(reader.MAX_FILE+1),'metadata_size')
 def test_numpy_authenticated_shape(self):
  fields=['Metadata-Version','Name','Version','Summary','Author','Maintainer-Email','License']+['Classifier']*20+['Project-URL']*6+['Requires-Python','Description-Content-Type'];raw=emit(fields,971,'numpy','2.3.2');self.assertEqual(reader.parse_distribution(raw),('numpy','2.3.2'));s=reader.header_accounting(raw.decode().splitlines());self.assertEqual((s['logical_fields'],s['physical_header_lines'],s['continuation_lines'],s['repeated_occurrences']),(35,1006,971,24))
 def test_pandas_authenticated_shape(self):
  fields=['Metadata-Version','Name','Version','Summary','Author-Email','License']+['Classifier']*15+['Project-URL']*3+['Requires-Python']+['Requires-Dist']*85+['Provides-Extra']*23+['Description-Content-Type'];raw=emit(fields,1249,'pandas','2.3.1');self.assertEqual(reader.parse_distribution(raw),('pandas','2.3.1'));s=reader.header_accounting(raw.decode().splitlines());self.assertEqual((s['logical_fields'],s['physical_header_lines'],s['continuation_lines'],s['repeated_occurrences']),(134,1383,1249,122))
 def test_accounting_and_serialization_deterministic(self):
  raw=folded(100);self.assertEqual(json.dumps(reader.header_accounting(raw.decode().splitlines()),sort_keys=True),json.dumps(reader.header_accounting(raw.decode().splitlines()),sort_keys=True))
 def test_name_version_format_and_case_preserved(self):self.assertEqual(reader.parse_distribution(emit(['Metadata-Version','Name','Version','License'],500,'GPUtil','1.4.0')),('GPUtil','1.4.0'))
 def test_no_application_or_site_imports(self):
  before=set(sys.modules);self.good(folded(900));self.assertEqual(set(sys.modules),before);self.assertNotIn('site',sys.modules)
if __name__=='__main__':unittest.main(verbosity=2)
