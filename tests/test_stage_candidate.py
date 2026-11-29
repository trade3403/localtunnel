"""Stage real CI archives and exercise fail-closed install behavior."""
import hashlib
import io
import os
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "deploy"))
from stage_candidate import stage
from candidate_stage_lock import stage_lock
from release_candidate import build

SHA = "a" * 40

class StageTests(unittest.TestCase):
    def test_stage_and_reject(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = root / "versions"
            store.mkdir(mode=0o700)
            archive = root / "relay.tar.gz"
            files = {"bin/localtunnel-relay": (b"fixture", 0o755),
                     "docs/v1.0.md": (b"docs", 0o644)}
            data, _ = build("relay", SHA, files)
            archive.write_bytes(data)
            digest = hashlib.sha256(data).hexdigest()
            with self.assertRaises(ValueError):
                stage(archive, store, "relay", SHA, "0"*64)
            with self.assertRaises(ValueError):
                stage(archive, store, "relay", "b"*40, digest)
            lock = store / ".stage-flock"
            self.assertEqual(set(store.iterdir()), {lock})
            self.assertEqual(lock.stat().st_mode & 0o777, 0o600)
            inode = lock.stat().st_ino
            with stage_lock(store):
                with self.assertRaises(BlockingIOError):
                    stage(archive, store, "relay", SHA, digest)
            self.assertEqual(lock.stat().st_ino, inode)
            dest = stage(archive, store, "relay", SHA, digest)
            self.assertEqual((dest/"bin/localtunnel-relay").read_bytes(), b"fixture")
            self.assertEqual((dest/"bin/localtunnel-relay").stat().st_mode & 0o777, 0o755)
            with self.assertRaises(FileExistsError):
                stage(archive, store, "relay", SHA, digest)
            with self.assertRaises(ValueError):
                stage(archive, store, "center", SHA, digest)
            self.assertEqual(set(store.iterdir()), {dest, lock})
            self.assertEqual(lock.stat().st_ino, inode)
            bad = root / "bad.tar.gz"
            with tarfile.open(bad, "w:gz") as tar:
                item = tarfile.TarInfo("../escape")
                item.size = 1
                tar.addfile(item, io.BytesIO(b"x"))
            with self.assertRaises(ValueError):
                stage(bad, store, "relay", "c"*40, hashlib.sha256(bad.read_bytes()).hexdigest())
            self.assertFalse((root/"escape").exists())
            self.assertEqual(set(store.iterdir()), {dest, lock})
            self.assertEqual(lock.stat().st_ino, inode)
            link = root / "linked"
            link.symlink_to(store, target_is_directory=True)
            with self.assertRaises(ValueError):
                stage(archive, link, "relay", SHA, digest)

def real_packages(directory, sha):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for role in ("center", "relay"):
            archive = directory / f"localtunnel-{role}-linux-x86_64-{sha[:12]}-unsigned.tar.gz"
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            dest = stage(archive, root, role, sha, digest)
            binary = dest / ("bin/localtunnel-server" if role == "center" else "bin/localtunnel-relay")
            assert binary.read_bytes()[:4] == b"\x7fELF" and os.access(binary, os.X_OK)
        assert {p.name for p in root.iterdir()} == {".stage-flock", "center-"+sha, "relay-"+sha}

if __name__ == "__main__":
    if len(sys.argv) == 3:
        real_packages(Path(sys.argv[1]), sys.argv[2])
    else:
        unittest.main()
