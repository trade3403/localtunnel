import hashlib
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "deploy"))
from stage_candidate import stage
from select_candidate import select
from release_candidate import build

class SelectionTests(unittest.TestCase):
    def test_initial_selection(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = root / "store"
            store.mkdir(mode=0o700)
            files = {"bin/localtunnel-relay": (b"fixture", 0o755), "docs/v1.0.md": (b"docs", 0o644)}
            for sha in ("a"*40, "b"*40):
                data, _ = build("relay", sha, files)
                archive = root / "candidate"
                archive.write_bytes(data)
                stage(archive, store, "relay", sha, hashlib.sha256(data).hexdigest())
            current = select(store, "relay", "a"*40)
            self.assertEqual(current.readlink(), Path("relay-"+"a"*40))
            self.assertEqual(select(store, "relay", "a"*40), current)
            with self.assertRaises(ValueError):
                select(store, "relay", "b"*40)
            (current/"bin/localtunnel-relay").write_bytes(b"tampered")
            with self.assertRaises(ValueError):
                select(store, "relay", "a"*40)
            self.assertEqual(current.readlink(), Path("relay-"+"a"*40))

if __name__ == "__main__":
    unittest.main()
