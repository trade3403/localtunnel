import os
from pathlib import Path
import sys
import tempfile
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"deploy"))
import relay_maintenance_journal as j

class JournalTests(unittest.TestCase):
    def test_incomplete_blocks_and_terminal_allows(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            self.assertIsNone(j.read(root))
            record=j.begin(root,"a"*40,"b"*40,"localtunnel-relay.service")
            self.assertEqual(j.read(root),record)
            self.assertEqual((root/j.NAME).stat().st_mode & 0o777,0o600)
            for phase in ("stopping","switching","starting","rolling_back","restoring"):
                j.advance(root,record,phase)
                self.assertEqual(j.read(root)["phase"],phase)
                with self.assertRaises(ValueError):
                    j.begin(root,"b"*40,"c"*40,"localtunnel-relay.service")
            j.advance(root,record,"rolled_back")
            self.assertEqual(j.begin(root,"a"*40,"c"*40,"localtunnel-relay.service")["phase"],"prepared")
    def test_unsafe_journal(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            p=root/j.NAME
            p.symlink_to("/dev/null")
            with self.assertRaises(OSError): j.read(root)
            p.unlink()
            p.write_text("{}")
            p.chmod(0o600)
            with self.assertRaises(ValueError): j.read(root)

if __name__=="__main__":
    unittest.main()
