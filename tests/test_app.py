import tempfile, unittest
from pathlib import Path
import app
class TestDemo(unittest.TestCase):
 def test_workflow(self):
  with tempfile.TemporaryDirectory() as d:
   app.DB=Path(d)/'test.db'; app.init(); self.assertEqual(app.demo()['inserted'],8); self.assertEqual(len(app.incidents()['incidents']),3); self.assertEqual(app.demo()['new_incidents'],0)
   p=app.incidents()['incidents'][0]; self.assertFalse(app.decision(p['id'],app.Decision(action='Approved'))['executed']); self.assertTrue(app.report(p['id']).body.startswith(b'%PDF'))
 def test_invalid(self):
  with self.assertRaises(ValueError): app.ingest('wrong\n1')
if __name__=='__main__': unittest.main()
