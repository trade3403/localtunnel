"""Unsigned Windows candidate: verify against a trusted external SHA-256."""
import hashlib
import json
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

NAME = "localtunnel-desktop-windows-x86_64.exe"
ROOT = Path(__file__).resolve().parents[1]

def fingerprint(path):
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode) or not 0 < st.st_size <= 512 * 1024 * 1024:
        raise ValueError("invalid installer")
    with path.open("rb") as stream:
        if stream.read(2) != b"MZ":
            raise ValueError("not a Windows executable")
        stream.seek(0)
        return hashlib.file_digest(stream, "sha256").hexdigest(), st.st_size

def manifest(path, sha):
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise ValueError("invalid commit")
    digest, size = fingerprint(path)
    return dict(schema=1, product="LocalTunnel", version_channel="v1.0-development",
                target="windows-x86_64", source_commit=sha, role="desktop",
                unsigned_candidate=True, production_ready=False,
                files=[dict(path=NAME, sha256=digest, size=size)])

def verify(directory, sha, trusted_digest):
    if not re.fullmatch(r"[0-9a-f]{64}", trusted_digest):
        raise ValueError("invalid trusted digest")
    actual = manifest(directory / NAME, sha)
    if actual["files"][0]["sha256"] != trusted_digest:
        raise ValueError("installer digest mismatch")
    if json.loads((directory / "manifest.json").read_text(encoding="utf-8")) != actual:
        raise ValueError("manifest mismatch")
    if (directory / "SHA256SUMS").read_text(encoding="utf-8") != f"{trusted_digest}  {NAME}\n":
        raise ValueError("checksum list mismatch")

def build(source, directory, sha):
    original = manifest(source, sha)
    directory.mkdir(parents=True, exist_ok=False)
    shutil.copyfile(source, directory / NAME)
    digest = original["files"][0]["sha256"]
    (directory / "manifest.json").write_text(json.dumps(original, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    (directory / "SHA256SUMS").write_text(f"{digest}  {NAME}\n", encoding="utf-8")
    verify(directory, sha, digest)
    return digest

class CandidateTests(unittest.TestCase):
    def test_tampering(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "input.exe"
            source.write_bytes(b"MZcandidate")
            out = root / "out"
            sha = "a" * 40
            digest = build(source, out, sha)
            verify(out, sha, digest)
            with self.assertRaises(ValueError):
                verify(out, "b" * 40, digest)
            (out / NAME).write_bytes(b"MZmodified!")
            with self.assertRaises(ValueError):
                verify(out, sha, digest)
            (out / NAME).write_bytes(source.read_bytes())
            (out / "manifest.json").write_text("{}", encoding="utf-8")
            with self.assertRaises(ValueError):
                verify(out, sha, digest)
            (out / "manifest.json").write_text(json.dumps(manifest(source, sha)), encoding="utf-8")
            (out / "SHA256SUMS").write_text("bad", encoding="utf-8")
            with self.assertRaises(ValueError):
                verify(out, sha, digest)

if __name__ == "__main__":
    if sys.argv[1:] == ["test"]:
        unittest.main(argv=[sys.argv[0]])
    elif len(sys.argv) == 4:
        source, out, sha = sys.argv[1:]
        if subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip() != sha:
            raise ValueError("source commit mismatch")
        print(build(Path(source), Path(out), sha))
    elif len(sys.argv) == 5 and sys.argv[1] == "verify":
        verify(Path(sys.argv[2]), sys.argv[3], sys.argv[4])
    else:
        raise SystemExit("test | SOURCE OUT SHA | verify OUT SHA TRUSTED_DIGEST")
