import ast,pathlib,unittest,json,socket,time
from unittest.mock import patch
src=(pathlib.Path(__file__).resolve().parents[1]/'operational/source-get-probe.py').read_text();tree=ast.parse(src);ns={'os':__import__('os'),'stat':__import__('stat'),'P':pathlib.Path,'json':json,'time':time,'PID':697690,'SNIPPET_SHA':'review-test'}
for n in tree.body:
 if isinstance(n,ast.FunctionDef):exec(compile(ast.Module(body=[n],type_ignores=[]),'<review-helper>','exec'),ns)
class Connection:
 def __init__(self,response):self.response=bytearray(response);self.sent=b'';self.read=0
 def __enter__(self):return self
 def __exit__(self,*args):pass
 def settimeout(self,*args):pass
 def sendall(self,data):self.sent+=data
 def recv(self,n):self.read+=n;return bytes([self.response.pop(0)]) if self.response else b''
class ProbeTests(unittest.TestCase):
 def test_get_once_no_body_or_credentials(self):
  c=Connection(b'HTTP/1.1 302 Found\r\nLocation: /dashboard\r\n\r\nSECRET_BODY')
  with patch.object(socket,'create_connection',return_value=c) as f:r=ns['one_local_get']()
  self.assertEqual(f.call_count,1);self.assertEqual(c.sent,b'GET /setup HTTP/1.1\r\nHost: 127.0.0.1:5001\r\nConnection: close\r\n\r\n');self.assertEqual(bytes(c.response),b'SECRET_BODY');self.assertEqual(r['status'],302)
 def test_wrong_status_no_retry(self):
  with patch.object(socket,'create_connection',return_value=Connection(b'HTTP/1.1 200 OK\r\n\r\n')) as f:
   with self.assertRaisesRegex(RuntimeError,'did_not_redirect'):ns['one_local_get']()
  self.assertEqual(f.call_count,1)
 def test_truncated_header(self):
  with patch.object(socket,'create_connection',return_value=Connection(b'HTTP/1.1 302 Found\r\n')):
   with self.assertRaisesRegex(RuntimeError,'truncated'):ns['one_local_get']()
 def test_header_budget(self):
  with patch.object(socket,'create_connection',return_value=Connection(b'HTTP/1.1 302 Found\r\nX: '+b'a'*9000)):
   with self.assertRaisesRegex(RuntimeError,'header_bound'):ns['one_local_get']()
 def test_bad_protocol(self):
  with patch.object(socket,'create_connection',return_value=Connection(b'BAD 302\r\n\r\n')):
   with self.assertRaisesRegex(RuntimeError,'format'):ns['one_local_get']()
 def test_reviewed_functions_present(self):
  for name in ['certify_get_source','certify_listener','one_local_get']:self.assertIn(name,ns)
 def test_no_redirect_or_auth_library(self):
  text=ast.get_source_segment(src,next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='one_local_get'))
  self.assertNotIn('Cookie:',text);self.assertNotIn('Authorization:',text);self.assertNotIn('POST ',text);self.assertIn("connection.recv(1)",text)
if __name__=='__main__':unittest.main(verbosity=2)
