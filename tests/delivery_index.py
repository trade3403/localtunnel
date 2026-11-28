"""Combine independently obtained unsigned candidate directories; never authorize release."""
import hashlib
import json
from pathlib import Path
import re
import stat
import sys
import tempfile
import unittest

def fingerprint(path):
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode) or not 0 < st.st_size <= 512 * 1024 * 1024:
        raise ValueError("invalid candidate file")
    with path.open("rb") as stream:
        return {"size": st.st_size, "sha256": hashlib.file_digest(stream, "sha256").hexdigest()}

def names(target, sha):
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise ValueError("invalid source SHA")
    if target == "linux-x86_64":
        return {role: f"localtunnel-{role}-{target}-{sha[:12]}-unsigned.tar.gz" for role in ("center", "relay")}
    if target == "windows-x86_64":
        return {"desktop": "localtunnel-desktop-windows-x86_64.exe"}
    raise ValueError("unsupported target")

def fragment(directory, target, sha):
    files = []
    for role, name in sorted(names(target, sha).items()):
        files.append(dict(role=role, target=target, path=name, **fingerprint(directory / name)))
    expected = sorted(f"{f['sha256']}  {f['path']}" for f in files)
    if (directory / "SHA256SUMS").read_text(encoding="ascii").splitlines() != expected:
        raise ValueError("candidate checksum list mismatch")
    return dict(schema=1, product="LocalTunnel", version_channel="v1.0-development",
                source_commit=sha, unsigned_candidate=True, production_ready=False, files=files)

def write_fragment(directory, target, sha):
    value = fragment(directory, target, sha)
    (directory / "delivery-fragment.json").write_text(json.dumps(value, indent=2, sort_keys=True)+"\n", encoding="utf-8")

def combine(linux, windows, sha):
    result = []
    for directory, target in ((linux, "linux-x86_64"), (windows, "windows-x86_64")):
        expected = fragment(directory, target, sha)
        if json.loads((directory / "delivery-fragment.json").read_text(encoding="utf-8")) != expected:
            raise ValueError("fragment mismatch")
        result.extend(expected["files"])
    return dict(schema=1, product="LocalTunnel", version_channel="v1.0-development",
                source_commit=sha, unsigned_candidate=True, production_ready=False, files=result)

class Tests(unittest.TestCase):
    def test_combine(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            sha = "a"*40
            linux, windows = root/"linux", root/"windows"
            for directory, target in ((linux, "linux-x86_64"), (windows, "windows-x86_64")):
                directory.mkdir()
                sums = []
                for name in names(target, sha).values():
                    (directory/name).write_bytes(name.encode())
                    sums.append(f"{fingerprint(directory/name)['sha256']}  {name}")
                (directory/"SHA256SUMS").write_text("\n".join(sorted(sums))+"\n")
                write_fragment(directory, target, sha)
            self.assertEqual(len(combine(linux, windows, sha)["files"]), 3)
            with self.assertRaises((ValueError, FileNotFoundError)):
                combine(linux, windows, "b"*40)
            path = windows/"delivery-fragment.json"
            original = path.read_text()
            path.write_text("{}")
            with self.assertRaises(ValueError):
                combine(linux, windows, sha)
            path.write_text(original)
            (windows/names("windows-x86_64", sha)["desktop"]).write_bytes(b"modified")
            with self.assertRaises(ValueError):
                combine(linux, windows, sha)

if __name__ == "__main__":
    if sys.argv[1:] == ["test"]:
        unittest.main(argv=[sys.argv[0]])
    elif len(sys.argv) == 5 and sys.argv[1] == "fragment":
        write_fragment(Path(sys.argv[2]), sys.argv[3], sys.argv[4])
    elif len(sys.argv) == 6 and sys.argv[1] == "combine":
        result = combine(Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[4])
        with Path(sys.argv[5]).open("x", encoding="utf-8") as stream:
            json.dump(result, stream, indent=2, sort_keys=True)
            stream.write("\n")
    else:
        raise SystemExit("test | fragment DIR TARGET SHA | combine LINUX WINDOWS SHA OUTPUT")
