"""Root-only switch tests with mocked manager admission; real service lifecycle is separate."""
import hashlib
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"deploy"))
import switch_relay_candidate as sw
from release_candidate import build
from stage_candidate import stage
from select_candidate import select

class SwitchTests(unittest.TestCase):
    def test_guarded_switch(self):
        self.assertEqual(os.geteuid(),0)
        with tempfile.TemporaryDirectory(dir="/var/lib") as tmp:
            root=Path(tmp)
            store=root/"versions"
            store.mkdir(mode=0o755)
            old,new="a"*40,"b"*40
            for sha in (old,new):
                data,_=build("relay",sha,{"bin/localtunnel-relay":(sha.encode(),0o755),"docs/v1.0.md":(b"docs",0o644)})
                archive=root/"archive"
                archive.write_bytes(data)
                stage(archive,store,"relay",sha,hashlib.sha256(data).hexdigest()).chmod(0o755)
            current=select(store,"relay",old)
            unit="localtunnel-relay.service"
            with patch.object(sw,"offline",side_effect=ValueError("running")):
                with self.assertRaises(ValueError):
                    sw.switch(store,old,new,unit)
            self.assertEqual(current.readlink(),Path("relay-"+old))
            with patch.object(sw,"offline",side_effect=[None,ValueError("race")]):
                with self.assertRaises(ValueError):
                    sw.switch(store,old,new,unit)
            self.assertFalse(os.path.lexists(store/"relay-switch-pending"))
            with patch.object(sw,"offline"):
                sw.switch(store,old,new,unit)
                self.assertEqual(current.readlink(),Path("relay-"+new))
                with self.assertRaises(ValueError):
                    sw.switch(store,old,new,unit)
                sw.switch(store,new,old,unit)
            self.assertEqual(current.readlink(),Path("relay-"+old))
            (store/("relay-"+new)/"bin/localtunnel-relay").write_bytes(b"bad")
            with patch.object(sw,"offline"):
                with self.assertRaises(ValueError):
                    sw.switch(store,old,new,unit)
    def test_manager_admission(self):
        with patch.object(sw,"systemctl",side_effect=["loaded"]):
            with self.assertRaises(ValueError): sw.offline("localtunnel-relay.service")
        with patch.object(sw,"systemctl",side_effect=["masked","active"]):
            with self.assertRaises(ValueError): sw.offline("localtunnel-relay.service")
        with patch.object(sw,"systemctl",side_effect=["masked","inactive","123"]):
            with self.assertRaises(ValueError): sw.offline("localtunnel-relay.service")
        with patch.object(sw,"systemctl",side_effect=["masked","inactive","0","0",""]):
            sw.offline("localtunnel-relay.service")

if __name__=="__main__":
    unittest.main()
