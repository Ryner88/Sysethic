import sys,pathlib,unittest
from unittest.mock import patch
P=pathlib.Path(__file__).resolve().parents[1];sys.path.insert(0,str(P/'components'))
import privileged_dispatcher as d
import workflow_common as w
class RPC(unittest.TestCase):
 def test_slow_fragmentation_cannot_reset_deadline(self):
  class Stream:
   now=0
   def settimeout(self,value):self.timeout=value
   def recv(self,n):self.now+=.1;return b' '
  stream=Stream()
  with patch.object(d.time,'monotonic',side_effect=lambda:stream.now):
   with self.assertRaisesRegex(w.Stop,'absolute_deadline'):d._recv(stream,deadline=.15)
  self.assertLessEqual(stream.now,.2)
 def test_complete_fragmented_frame(self):
  class Stream:
   def __init__(self):self.parts=iter([b'{"ok":',b'true}',b'\n'])
   def recv(self,n):return next(self.parts)
   def settimeout(self,value):pass
  self.assertEqual(d._recv(Stream(),deadline=d.time.monotonic()+1),{'ok':True})
if __name__=='__main__':unittest.main(verbosity=2)
